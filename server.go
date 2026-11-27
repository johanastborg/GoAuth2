package goauth2

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// UserAuthorizationFunc authenticates the resource owner during an /authorize request
// and returns their user ID. If the user is not authenticated (e.g., redirected to a login form),
// the handler may write its own HTTP response and return ("", nil) to halt further processing,
// or return an *OAuthError / error to return an OAuth error response.
type UserAuthorizationFunc func(w http.ResponseWriter, r *http.Request) (userID string, err error)

// PasswordAuthorizationFunc authenticates resource owner credentials for grant_type=password
// and returns the authenticated userID, or ErrInvalidGrant if credentials are invalid.
type PasswordAuthorizationFunc func(ctx context.Context, clientID, username, password string) (userID string, err error)

// Config configures an OAuth 2.0 Server.
type Config struct {
	// AuthCodeTTL is the lifetime of authorization codes (default: 5 minutes).
	AuthCodeTTL time.Duration
	// AccessTokenTTL is the lifetime of access tokens (default: 1 hour).
	AccessTokenTTL time.Duration
	// RefreshTokenTTL is the lifetime of refresh tokens (default: 7 days).
	RefreshTokenTTL time.Duration
	// DisableRefreshTokens disables issuing refresh tokens on authorization_code and password grants.
	DisableRefreshTokens bool
	// DisableRefreshRotation keeps the existing refresh token instead of rotating on refresh_token grant.
	DisableRefreshRotation bool
	// AllowPublicClientsWithoutPKCE relaxes PKCE enforcement for public clients (default: false; PKCE required).
	AllowPublicClientsWithoutPKCE bool
	// TokenGenerator customizes token generation (default: RandomTokenGenerator).
	TokenGenerator TokenGenerator
	// UserAuthorizationHandler authenticates the end user on /authorize.
	UserAuthorizationHandler UserAuthorizationFunc
	// PasswordAuthorizationHandler enables grant_type=password when non-nil.
	PasswordAuthorizationHandler PasswordAuthorizationFunc
	// Issuer is an optional issuer URI returned in token introspection responses.
	Issuer string
	// Now overrides time.Now for testing.
	Now func() time.Time
}

func (c *Config) applyDefaults() {
	if c.AuthCodeTTL <= 0 {
		c.AuthCodeTTL = 5 * time.Minute
	}
	if c.AccessTokenTTL <= 0 {
		c.AccessTokenTTL = time.Hour
	}
	if c.RefreshTokenTTL <= 0 {
		c.RefreshTokenTTL = 7 * 24 * time.Hour
	}
	if c.TokenGenerator == nil {
		c.TokenGenerator = NewRandomTokenGenerator()
	}
	if c.Now == nil {
		c.Now = time.Now
	}
}

// Server implements an OAuth 2.0 Authorization Server (RFC 6749, RFC 7009, RFC 7636, RFC 7662).
type Server struct {
	store Store
	cfg   Config
}

// NewServer creates a new OAuth 2.0 Server backed by store.
func NewServer(store Store, cfg Config) *Server {
	cfg.applyDefaults()
	return &Server{
		store: store,
		cfg:   cfg,
	}
}

// Store returns the underlying Store.
func (s *Server) Store() Store {
	return s.store
}

// RegisterRoutes mounts the standard OAuth 2.0 endpoints under prefix (default "/oauth") on mux:
//   - GET/POST <prefix>/authorize
//   - POST     <prefix>/token
//   - POST     <prefix>/revoke
//   - POST     <prefix>/introspect
func (s *Server) RegisterRoutes(mux *http.ServeMux, prefix string) {
	if prefix == "" {
		prefix = "/oauth"
	}
	prefix = strings.TrimRight(prefix, "/")
	mux.HandleFunc(prefix+"/authorize", s.HandleAuthorize)
	mux.HandleFunc(prefix+"/token", s.HandleToken)
	mux.HandleFunc(prefix+"/revoke", s.HandleRevoke)
	mux.HandleFunc(prefix+"/introspect", s.HandleIntrospect)
}

// ValidateAccessToken implements TokenValidator for middleware integration.
func (s *Server) ValidateAccessToken(ctx context.Context, accessToken string) (*Token, error) {
	if accessToken == "" {
		return nil, ErrNotFound
	}
	tok, err := s.store.GetByAccessToken(ctx, accessToken)
	if err != nil {
		return nil, err
	}
	if tok.IsAccessExpired(s.cfg.Now()) {
		_ = s.store.RevokeAccessToken(ctx, accessToken)
		return nil, ErrNotFound
	}
	return tok, nil
}

// tokenResponse is the JSON payload returned by /oauth/token (RFC 6749 Section 5.1).
type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// introspectionResponse is the JSON payload returned by /oauth/introspect (RFC 7662 Section 2.2).
type introspectionResponse struct {
	Active    bool   `json:"active"`
	Scope     string `json:"scope,omitempty"`
	ClientID  string `json:"client_id,omitempty"`
	Username  string `json:"username,omitempty"`
	Sub       string `json:"sub,omitempty"`
	TokenType string `json:"token_type,omitempty"`
	Exp       int64  `json:"exp,omitempty"`
	Iat       int64  `json:"iat,omitempty"`
	Iss       string `json:"iss,omitempty"`
}

// HandleAuthorize handles GET and POST requests to the OAuth 2.0 Authorization Endpoint (RFC 6749 Section 4.1.1).
func (s *Server) HandleAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeJSONError(w, ErrInvalidRequest.WithDescription("Only GET and POST methods are allowed."))
		return
	}

	if err := r.ParseForm(); err != nil {
		writeJSONError(w, ErrInvalidRequest.WithDescription("Malformed query or form parameters."))
		return
	}

	clientID := r.Form.Get("client_id")
	if clientID == "" {
		writeJSONError(w, ErrInvalidRequest.WithDescription("Missing required parameter: client_id."))
		return
	}

	client, err := s.store.GetClient(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeJSONError(w, ErrInvalidRequest.WithDescription("Unknown client_id."))
			return
		}
		writeJSONError(w, ErrServerError)
		return
	}

	redirectURI := r.Form.Get("redirect_uri")
	if redirectURI == "" {
		if len(client.RedirectURIs) == 1 {
			redirectURI = client.RedirectURIs[0]
		} else {
			writeJSONError(w, ErrInvalidRequest.WithDescription("Missing required parameter: redirect_uri."))
			return
		}
	} else if !client.AllowsRedirectURI(redirectURI) {
		// Per RFC 6749 Section 4.1.2.1: MUST NOT redirect to an unregistered redirect_uri.
		writeJSONError(w, ErrInvalidRequest.WithDescription("Unregistered redirect_uri."))
		return
	}

	state := r.Form.Get("state")

	if !client.SupportsGrant(GrantAuthorizationCode) {
		redirectWithError(w, r, redirectURI, state, ErrUnauthorizedClient)
		return
	}

	responseType := ResponseType(r.Form.Get("response_type"))
	if responseType != ResponseTypeCode {
		redirectWithError(w, r, redirectURI, state, ErrUnsupportedResponseType)
		return
	}

	requestedScopes := ParseScopes(r.Form.Get("scope"))
	scopes, ok := client.ResolveScopes(requestedScopes)
	if !ok {
		redirectWithError(w, r, redirectURI, state, ErrInvalidScope)
		return
	}

	codeChallenge := r.Form.Get("code_challenge")
	codeChallengeMethod := CodeChallengeMethod(r.Form.Get("code_challenge_method"))
	if codeChallenge != "" {
		if codeChallengeMethod == "" {
			codeChallengeMethod = CodeChallengePlain
		}
		if codeChallengeMethod != CodeChallengePlain && codeChallengeMethod != CodeChallengeS256 {
			redirectWithError(w, r, redirectURI, state, ErrInvalidRequest.WithDescription("Unsupported code_challenge_method; expected S256 or plain."))
			return
		}
	} else if client.Public && !s.cfg.AllowPublicClientsWithoutPKCE {
		redirectWithError(w, r, redirectURI, state, ErrInvalidRequest.WithDescription("PKCE code_challenge is required for public clients."))
		return
	}

	if s.cfg.UserAuthorizationHandler == nil {
		redirectWithError(w, r, redirectURI, state, ErrServerError.WithDescription("User authorization handler is not configured."))
		return
	}

	userID, err := s.cfg.UserAuthorizationHandler(w, r)
	if err != nil {
		var oauthErr *OAuthError
		if errors.As(err, &oauthErr) {
			redirectWithError(w, r, redirectURI, state, oauthErr)
			return
		}
		redirectWithError(w, r, redirectURI, state, ErrAccessDenied)
		return
	}
	if userID == "" {
		// Handler took control of the response (e.g. rendered a login page or 401 prompt).
		return
	}

	rawCode, err := s.cfg.TokenGenerator.GenerateAuthCode(r.Context())
	if err != nil {
		redirectWithError(w, r, redirectURI, state, ErrServerError)
		return
	}

	now := s.cfg.Now()
	authCode := &AuthCode{
		Code:                rawCode,
		ClientID:            client.ID,
		UserID:              userID,
		RedirectURI:         redirectURI,
		Scopes:              scopes,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		CreatedAt:           now,
		ExpiresAt:           now.Add(s.cfg.AuthCodeTTL),
	}

	if err := s.store.SaveAuthCode(r.Context(), authCode); err != nil {
		redirectWithError(w, r, redirectURI, state, ErrServerError)
		return
	}

	target, err := url.Parse(redirectURI)
	if err != nil {
		writeJSONError(w, ErrInvalidRequest.WithDescription("Invalid redirect_uri."))
		return
	}
	q := target.Query()
	q.Set("code", rawCode)
	if state != "" {
		q.Set("state", state)
	}
	target.RawQuery = q.Encode()

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	http.Redirect(w, r, target.String(), http.StatusFound)
}

// HandleToken handles POST requests to the OAuth 2.0 Token Endpoint (RFC 6749 Section 3.2).
func (s *Server) HandleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSONError(w, ErrInvalidRequest.WithDescription("Token endpoint requires POST."))
		return
	}

	if err := r.ParseForm(); err != nil {
		writeJSONError(w, ErrInvalidRequest.WithDescription("Malformed form body."))
		return
	}

	grantType := GrantType(r.PostForm.Get("grant_type"))
	if grantType == "" {
		writeJSONError(w, ErrInvalidRequest.WithDescription("Missing required parameter: grant_type."))
		return
	}

	switch grantType {
	case GrantAuthorizationCode:
		s.handleAuthorizationCodeGrant(w, r)
	case GrantClientCredentials:
		s.handleClientCredentialsGrant(w, r)
	case GrantRefreshToken:
		s.handleRefreshTokenGrant(w, r)
	case GrantPassword:
		s.handlePasswordGrant(w, r)
	default:
		writeJSONError(w, ErrUnsupportedGrantType)
	}
}

func (s *Server) handleAuthorizationCodeGrant(w http.ResponseWriter, r *http.Request) {
	client, oauthErr := s.authenticateClient(r, true)
	if oauthErr != nil {
		writeTokenError(w, oauthErr)
		return
	}
	if !client.SupportsGrant(GrantAuthorizationCode) {
		writeTokenError(w, ErrUnauthorizedClient)
		return
	}

	codeStr := r.PostForm.Get("code")
	if codeStr == "" {
		writeTokenError(w, ErrInvalidRequest.WithDescription("Missing required parameter: code."))
		return
	}

	authCode, err := s.store.ConsumeAuthCode(r.Context(), codeStr)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeTokenError(w, ErrInvalidGrant.WithDescription("Invalid or already used authorization code."))
			return
		}
		writeTokenError(w, ErrServerError)
		return
	}

	if authCode.IsExpired(s.cfg.Now()) {
		writeTokenError(w, ErrInvalidGrant.WithDescription("Authorization code has expired."))
		return
	}

	if authCode.ClientID != client.ID {
		writeTokenError(w, ErrInvalidGrant.WithDescription("Authorization code was not issued to this client."))
		return
	}

	redirectURI := r.PostForm.Get("redirect_uri")
	if authCode.RedirectURI != "" && redirectURI != authCode.RedirectURI {
		writeTokenError(w, ErrInvalidGrant.WithDescription("redirect_uri does not match the authorization request."))
		return
	}

	if authCode.CodeChallenge != "" {
		verifier := r.PostForm.Get("code_verifier")
		if !VerifyPKCE(authCode.CodeChallengeMethod, authCode.CodeChallenge, verifier) {
			writeTokenError(w, ErrInvalidGrant.WithDescription("PKCE code_verifier verification failed."))
			return
		}
	} else if client.Public && !s.cfg.AllowPublicClientsWithoutPKCE {
		writeTokenError(w, ErrInvalidGrant.WithDescription("PKCE is required for public clients."))
		return
	}

	issueRefresh := !s.cfg.DisableRefreshTokens && client.SupportsGrant(GrantRefreshToken)
	tok, err := s.issueToken(r.Context(), client.ID, authCode.UserID, authCode.Scopes, issueRefresh)
	if err != nil {
		writeTokenError(w, ErrServerError)
		return
	}

	s.writeIssuedToken(w, tok)
}

func (s *Server) handleClientCredentialsGrant(w http.ResponseWriter, r *http.Request) {
	client, oauthErr := s.authenticateClient(r, false)
	if oauthErr != nil {
		writeTokenError(w, oauthErr)
		return
	}
	if client.Public {
		writeTokenError(w, ErrUnauthorizedClient.WithDescription("Public clients cannot use client_credentials grant."))
		return
	}
	if !client.SupportsGrant(GrantClientCredentials) {
		writeTokenError(w, ErrUnauthorizedClient)
		return
	}

	requestedScopes := ParseScopes(r.PostForm.Get("scope"))
	scopes, ok := client.ResolveScopes(requestedScopes)
	if !ok {
		writeTokenError(w, ErrInvalidScope)
		return
	}

	// Per RFC 6749 Section 4.4.3, a refresh token SHOULD NOT be included for client_credentials.
	tok, err := s.issueToken(r.Context(), client.ID, "", scopes, false)
	if err != nil {
		writeTokenError(w, ErrServerError)
		return
	}

	s.writeIssuedToken(w, tok)
}

func (s *Server) handleRefreshTokenGrant(w http.ResponseWriter, r *http.Request) {
	client, oauthErr := s.authenticateClient(r, true)
	if oauthErr != nil {
		writeTokenError(w, oauthErr)
		return
	}
	if !client.SupportsGrant(GrantRefreshToken) {
		writeTokenError(w, ErrUnauthorizedClient)
		return
	}

	refreshStr := r.PostForm.Get("refresh_token")
	if refreshStr == "" {
		writeTokenError(w, ErrInvalidRequest.WithDescription("Missing required parameter: refresh_token."))
		return
	}

	existing, err := s.store.GetByRefreshToken(r.Context(), refreshStr)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeTokenError(w, ErrInvalidGrant.WithDescription("Invalid refresh token."))
			return
		}
		writeTokenError(w, ErrServerError)
		return
	}

	now := s.cfg.Now()
	if existing.IsRefreshExpired(now) {
		_ = s.store.RevokeRefreshToken(r.Context(), refreshStr)
		writeTokenError(w, ErrInvalidGrant.WithDescription("Refresh token has expired."))
		return
	}

	if existing.ClientID != client.ID {
		writeTokenError(w, ErrInvalidGrant.WithDescription("Refresh token does not belong to this client."))
		return
	}

	// Requested scopes on refresh must be a subset of originally granted scopes (RFC 6749 Section 6).
	scopes := existing.Scopes
	if rawScope := r.PostForm.Get("scope"); rawScope != "" {
		requested := ParseScopes(rawScope)
		for _, sc := range requested {
			if !slices.Contains(existing.Scopes, sc) {
				writeTokenError(w, ErrInvalidScope.WithDescription("Requested scope exceeds originally granted scope."))
				return
			}
		}
		scopes = requested
	}

	// Revoke old access token (and refresh token if rotating).
	_ = s.store.RevokeAccessToken(r.Context(), existing.AccessToken)
	if !s.cfg.DisableRefreshRotation {
		_ = s.store.RevokeRefreshToken(r.Context(), existing.RefreshToken)
		tok, err := s.issueToken(r.Context(), client.ID, existing.UserID, scopes, true)
		if err != nil {
			writeTokenError(w, ErrServerError)
			return
		}
		s.writeIssuedToken(w, tok)
		return
	}

	// Keep existing refresh token when rotation is disabled.
	accessStr, err := s.cfg.TokenGenerator.GenerateAccessToken(r.Context())
	if err != nil {
		writeTokenError(w, ErrServerError)
		return
	}
	tok := &Token{
		AccessToken:      accessStr,
		TokenType:        "Bearer",
		RefreshToken:     existing.RefreshToken,
		ClientID:         client.ID,
		UserID:           existing.UserID,
		Scopes:           scopes,
		AccessExpiresAt:  now.Add(s.cfg.AccessTokenTTL),
		RefreshExpiresAt: existing.RefreshExpiresAt,
		CreatedAt:        now,
	}
	if err := s.store.SaveToken(r.Context(), tok); err != nil {
		writeTokenError(w, ErrServerError)
		return
	}
	s.writeIssuedToken(w, tok)
}

func (s *Server) handlePasswordGrant(w http.ResponseWriter, r *http.Request) {
	if s.cfg.PasswordAuthorizationHandler == nil {
		writeTokenError(w, ErrUnsupportedGrantType)
		return
	}

	client, oauthErr := s.authenticateClient(r, true)
	if oauthErr != nil {
		writeTokenError(w, oauthErr)
		return
	}
	if !client.SupportsGrant(GrantPassword) {
		writeTokenError(w, ErrUnauthorizedClient)
		return
	}

	username := r.PostForm.Get("username")
	password := r.PostForm.Get("password")
	if username == "" || password == "" {
		writeTokenError(w, ErrInvalidRequest.WithDescription("Missing username or password."))
		return
	}

	requestedScopes := ParseScopes(r.PostForm.Get("scope"))
	scopes, ok := client.ResolveScopes(requestedScopes)
	if !ok {
		writeTokenError(w, ErrInvalidScope)
		return
	}

	userID, err := s.cfg.PasswordAuthorizationHandler(r.Context(), client.ID, username, password)
	if err != nil || userID == "" {
		writeTokenError(w, ErrInvalidGrant.WithDescription("Invalid resource owner credentials."))
		return
	}

	issueRefresh := !s.cfg.DisableRefreshTokens && client.SupportsGrant(GrantRefreshToken)
	tok, err := s.issueToken(r.Context(), client.ID, userID, scopes, issueRefresh)
	if err != nil {
		writeTokenError(w, ErrServerError)
		return
	}
	s.writeIssuedToken(w, tok)
}

// HandleRevoke implements RFC 7009 OAuth 2.0 Token Revocation (`POST /oauth/revoke`).
func (s *Server) HandleRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSONError(w, ErrInvalidRequest.WithDescription("Revocation endpoint requires POST."))
		return
	}
	if err := r.ParseForm(); err != nil {
		writeJSONError(w, ErrInvalidRequest.WithDescription("Malformed form body."))
		return
	}

	client, oauthErr := s.authenticateClient(r, true)
	if oauthErr != nil {
		writeTokenError(w, oauthErr)
		return
	}

	rawToken := r.PostForm.Get("token")
	if rawToken == "" {
		writeTokenError(w, ErrInvalidRequest.WithDescription("Missing required parameter: token."))
		return
	}

	hint := r.PostForm.Get("token_type_hint")
	ctx := r.Context()

	revokeIfOwned := func() {
		if hint == "refresh_token" {
			if tok, err := s.store.GetByRefreshToken(ctx, rawToken); err == nil && tok.ClientID == client.ID {
				_ = s.store.RevokeRefreshToken(ctx, rawToken)
				_ = s.store.RevokeAccessToken(ctx, tok.AccessToken)
				return
			}
		}
		if tok, err := s.store.GetByAccessToken(ctx, rawToken); err == nil && tok.ClientID == client.ID {
			_ = s.store.RevokeAccessToken(ctx, rawToken)
			if tok.RefreshToken != "" {
				_ = s.store.RevokeRefreshToken(ctx, tok.RefreshToken)
			}
			return
		}
		if tok, err := s.store.GetByRefreshToken(ctx, rawToken); err == nil && tok.ClientID == client.ID {
			_ = s.store.RevokeRefreshToken(ctx, rawToken)
			_ = s.store.RevokeAccessToken(ctx, tok.AccessToken)
		}
	}

	revokeIfOwned()

	// Per RFC 7009 Section 2.2: respond 200 OK whether or not the token existed.
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

// HandleIntrospect implements RFC 7662 OAuth 2.0 Token Introspection (`POST /oauth/introspect`).
func (s *Server) HandleIntrospect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSONError(w, ErrInvalidRequest.WithDescription("Introspection endpoint requires POST."))
		return
	}
	if err := r.ParseForm(); err != nil {
		writeJSONError(w, ErrInvalidRequest.WithDescription("Malformed form body."))
		return
	}

	// Require confidential client authentication to prevent token scanning (RFC 7662 Section 2.1).
	if _, oauthErr := s.authenticateClient(r, false); oauthErr != nil {
		writeTokenError(w, oauthErr)
		return
	}

	rawToken := r.PostForm.Get("token")
	if rawToken == "" {
		writeTokenError(w, ErrInvalidRequest.WithDescription("Missing required parameter: token."))
		return
	}

	ctx := r.Context()
	now := s.cfg.Now()
	hint := r.PostForm.Get("token_type_hint")

	var tok *Token
	var isRefresh bool

	if hint == "refresh_token" {
		if t, err := s.store.GetByRefreshToken(ctx, rawToken); err == nil {
			tok = t
			isRefresh = true
		}
	}
	if tok == nil {
		if t, err := s.store.GetByAccessToken(ctx, rawToken); err == nil {
			tok = t
			isRefresh = false
		} else if t, err := s.store.GetByRefreshToken(ctx, rawToken); err == nil {
			tok = t
			isRefresh = true
		}
	}

	inactive := introspectionResponse{Active: false}
	if tok == nil {
		writeJSON(w, http.StatusOK, inactive)
		return
	}

	var exp time.Time
	if isRefresh {
		if tok.IsRefreshExpired(now) {
			writeJSON(w, http.StatusOK, inactive)
			return
		}
		exp = tok.RefreshExpiresAt
	} else {
		if tok.IsAccessExpired(now) {
			writeJSON(w, http.StatusOK, inactive)
			return
		}
		exp = tok.AccessExpiresAt
	}

	resp := introspectionResponse{
		Active:    true,
		Scope:     JoinScopes(tok.Scopes),
		ClientID:  tok.ClientID,
		Username:  tok.UserID,
		Sub:       tok.UserID,
		TokenType: tok.TokenType,
		Exp:       exp.Unix(),
		Iat:       tok.CreatedAt.Unix(),
		Iss:       s.cfg.Issuer,
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) authenticateClient(r *http.Request, allowPublic bool) (*Client, *OAuthError) {
	clientID, clientSecret, hasBasic := r.BasicAuth()
	formClientID := r.PostForm.Get("client_id")
	formClientSecret := r.PostForm.Get("client_secret")

	if hasBasic && formClientID != "" && formClientID != clientID {
		return nil, ErrInvalidRequest.WithDescription("Conflicting client credentials in Authorization header and request body.")
	}
	if !hasBasic {
		clientID = formClientID
		clientSecret = formClientSecret
	}

	if clientID == "" {
		return nil, ErrInvalidClient.WithDescription("Missing client credentials.")
	}

	client, err := s.store.GetClient(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrInvalidClient
		}
		return nil, ErrServerError
	}

	if client.Public {
		if !allowPublic {
			return nil, ErrInvalidClient.WithDescription("Public clients are not permitted on this endpoint.")
		}
		return client, nil
	}

	if !client.VerifySecret(clientSecret) {
		return nil, ErrInvalidClient
	}
	return client, nil
}

func (s *Server) issueToken(ctx context.Context, clientID, userID string, scopes []string, includeRefresh bool) (*Token, error) {
	accessStr, err := s.cfg.TokenGenerator.GenerateAccessToken(ctx)
	if err != nil {
		return nil, err
	}

	now := s.cfg.Now()
	tok := &Token{
		AccessToken:     accessStr,
		TokenType:       "Bearer",
		ClientID:        clientID,
		UserID:          userID,
		Scopes:          scopes,
		AccessExpiresAt: now.Add(s.cfg.AccessTokenTTL),
		CreatedAt:       now,
	}

	if includeRefresh {
		refreshStr, err := s.cfg.TokenGenerator.GenerateRefreshToken(ctx)
		if err != nil {
			return nil, err
		}
		tok.RefreshToken = refreshStr
		tok.RefreshExpiresAt = now.Add(s.cfg.RefreshTokenTTL)
	}

	if err := s.store.SaveToken(ctx, tok); err != nil {
		return nil, err
	}
	return tok, nil
}

func (s *Server) writeIssuedToken(w http.ResponseWriter, tok *Token) {
	expiresIn := int64(tok.AccessExpiresAt.Sub(s.cfg.Now()).Seconds())
	if expiresIn < 0 {
		expiresIn = 0
	}
	resp := tokenResponse{
		AccessToken:  tok.AccessToken,
		TokenType:    tok.TokenType,
		ExpiresIn:    expiresIn,
		RefreshToken: tok.RefreshToken,
		Scope:        JoinScopes(tok.Scopes),
	}
	writeJSON(w, http.StatusOK, resp)
}

func writeTokenError(w http.ResponseWriter, oauthErr *OAuthError) {
	if oauthErr.StatusCode == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="oauth"`)
	}
	writeJSONError(w, oauthErr)
}

func writeJSONError(w http.ResponseWriter, oauthErr *OAuthError) {
	status := oauthErr.StatusCode
	if status == 0 {
		status = http.StatusBadRequest
	}
	writeJSON(w, status, oauthErr)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func redirectWithError(w http.ResponseWriter, r *http.Request, redirectURI, state string, oauthErr *OAuthError) {
	target, err := url.Parse(redirectURI)
	if err != nil {
		writeJSONError(w, oauthErr)
		return
	}
	q := target.Query()
	q.Set("error", oauthErr.Code)
	if oauthErr.Description != "" {
		q.Set("error_description", oauthErr.Description)
	}
	if state != "" {
		q.Set("state", state)
	}
	target.RawQuery = q.Encode()

	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target.String(), http.StatusFound)
}
