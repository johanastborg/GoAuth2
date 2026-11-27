package goauth2_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/johanastborg/GoAuth2"
	"github.com/johanastborg/GoAuth2/store/memory"
)

type fakeClock struct {
	now time.Time
}

func (c *fakeClock) Now() time.Time { return c.now }
func (c *fakeClock) Advance(d time.Duration) {
	c.now = c.now.Add(d)
}

func setupTestServer(t *testing.T) (*goauth2.Server, *httptest.Server, *fakeClock) {
	t.Helper()

	st := memory.New()
	ctx := context.Background()
	clock := &fakeClock{now: time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)}

	mustSaveClient(t, st, &goauth2.Client{
		ID:           "conf-client",
		Secret:       "conf-secret",
		RedirectURIs: []string{"https://app.example.com/callback"},
		AllowedGrants: []goauth2.GrantType{
			goauth2.GrantAuthorizationCode,
			goauth2.GrantClientCredentials,
			goauth2.GrantRefreshToken,
			goauth2.GrantPassword,
		},
		AllowedScopes: []string{"read", "write", "profile"},
	})

	mustSaveClient(t, st, &goauth2.Client{
		ID:           "pub-client",
		RedirectURIs: []string{"https://spa.example.com/callback"},
		AllowedGrants: []goauth2.GrantType{
			goauth2.GrantAuthorizationCode,
			goauth2.GrantRefreshToken,
		},
		AllowedScopes: []string{"read", "profile"},
		Public:        true,
	})

	oauthSrv := goauth2.NewServer(st, goauth2.Config{
		Issuer:          "https://auth.example.com",
		AuthCodeTTL:     5 * time.Minute,
		AccessTokenTTL:  15 * time.Minute,
		RefreshTokenTTL: 24 * time.Hour,
		Now:             clock.Now,
		UserAuthorizationHandler: func(_ http.ResponseWriter, r *http.Request) (string, error) {
			if u := r.Header.Get("X-Test-User"); u != "" {
				return u, nil
			}
			return "", goauth2.ErrAccessDenied
		},
		PasswordAuthorizationHandler: func(_ context.Context, _, username, password string) (string, error) {
			if username == "alice" && password == "correct-horse" {
				return "user-123", nil
			}
			return "", goauth2.ErrInvalidGrant
		},
	})
	_ = ctx

	mux := http.NewServeMux()
	oauthSrv.RegisterRoutes(mux, "/oauth")
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	return oauthSrv, ts, clock
}

func mustSaveClient(t *testing.T, st goauth2.Store, c *goauth2.Client) {
	t.Helper()
	if err := st.SaveClient(context.Background(), c); err != nil {
		t.Fatalf("SaveClient: %v", err)
	}
}

func TestAuthorizationCodeFlowWithPKCE(t *testing.T) {
	oauthSrv, ts, clock := setupTestServer(t)

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := goauth2.GenerateCodeChallengeS256(verifier)

	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	authURL, _ := url.Parse(ts.URL + "/oauth/authorize")
	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", "pub-client")
	q.Set("redirect_uri", "https://spa.example.com/callback")
	q.Set("scope", "read profile")
	q.Set("state", "xyz-state-1")
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	authURL.RawQuery = q.Encode()

	req, _ := http.NewRequest(http.MethodGet, authURL.String(), nil)
	req.Header.Set("X-Test-User", "user-alice")
	resp, err := noRedirectClient.Do(req)
	if err != nil {
		t.Fatalf("authorize request: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 Found, got %d", resp.StatusCode)
	}
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("missing Location header: %v", err)
	}
	if got := loc.Query().Get("state"); got != "xyz-state-1" {
		t.Fatalf("state mismatch: got %q", got)
	}
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("expected authorization code in redirect query: %s", loc.String())
	}

	// Exchange with wrong code_verifier must fail AND consume the single-use code.
	// Let's first test valid exchange, then test replay of the same code!
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"pub-client"},
		"code":          {code},
		"redirect_uri":  {"https://spa.example.com/callback"},
		"code_verifier": {verifier},
	}
	tokResp, err := http.PostForm(ts.URL+"/oauth/token", form)
	if err != nil {
		t.Fatalf("token exchange: %v", err)
	}
	defer tokResp.Body.Close()

	if tokResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on token exchange, got %d", tokResp.StatusCode)
	}

	var payload struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int64  `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
		Scope        string `json:"scope"`
	}
	if err := json.NewDecoder(tokResp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	if payload.AccessToken == "" || payload.RefreshToken == "" {
		t.Fatalf("expected access_token and refresh_token, got %+v", payload)
	}
	if payload.TokenType != "Bearer" {
		t.Fatalf("expected Bearer token_type, got %q", payload.TokenType)
	}

	// Replaying the same authorization code must be rejected (single-use).
	replayResp, err := http.PostForm(ts.URL+"/oauth/token", form)
	if err != nil {
		t.Fatalf("replay request: %v", err)
	}
	defer replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on authorization code replay, got %d", replayResp.StatusCode)
	}

	// Validate access token via TokenValidator interface before and after expiry.
	tok, err := oauthSrv.ValidateAccessToken(context.Background(), payload.AccessToken)
	if err != nil {
		t.Fatalf("ValidateAccessToken failed: %v", err)
	}
	if tok.UserID != "user-alice" || !tok.HasAllScopes("read", "profile") {
		t.Fatalf("unexpected token metadata: %+v", tok)
	}

	clock.Advance(16 * time.Minute)
	if _, err := oauthSrv.ValidateAccessToken(context.Background(), payload.AccessToken); err == nil {
		t.Fatalf("expected expired access token to fail validation")
	}
}

func TestPublicClientRequiresPKCE(t *testing.T) {
	_, ts, _ := setupTestServer(t)

	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	authURL := ts.URL + "/oauth/authorize?response_type=code&client_id=pub-client&redirect_uri=https://spa.example.com/callback"
	req, _ := http.NewRequest(http.MethodGet, authURL, nil)
	req.Header.Set("X-Test-User", "user-alice")
	resp, err := noRedirectClient.Do(req)
	if err != nil {
		t.Fatalf("authorize request: %v", err)
	}
	defer resp.Body.Close()

	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("expected redirect with error: %v", err)
	}
	if got := loc.Query().Get("error"); got != "invalid_request" {
		t.Fatalf("expected invalid_request when PKCE missing for public client, got %q", got)
	}
}

func TestClientCredentialsIntrospectAndRevoke(t *testing.T) {
	oauthSrv, ts, _ := setupTestServer(t)

	form := url.Values{
		"grant_type": {"client_credentials"},
		"scope":      {"read write"},
	}
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("conf-client", "conf-secret")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("client_credentials request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}

	var issued struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		Scope        string `json:"scope"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&issued)
	if issued.AccessToken == "" {
		t.Fatal("expected access_token")
	}
	if issued.RefreshToken != "" {
		t.Fatal("client_credentials must not issue a refresh_token")
	}

	// Introspect active token.
	introForm := url.Values{"token": {issued.AccessToken}}
	introReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/oauth/introspect", strings.NewReader(introForm.Encode()))
	introReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	introReq.SetBasicAuth("conf-client", "conf-secret")
	introResp, err := http.DefaultClient.Do(introReq)
	if err != nil {
		t.Fatalf("introspect: %v", err)
	}
	defer introResp.Body.Close()

	var introBody struct {
		Active   bool   `json:"active"`
		ClientID string `json:"client_id"`
		Scope    string `json:"scope"`
	}
	_ = json.NewDecoder(introResp.Body).Decode(&introBody)
	if !introBody.Active || introBody.ClientID != "conf-client" || introBody.Scope != "read write" {
		t.Fatalf("unexpected introspection payload: %+v", introBody)
	}

	// Revoke token.
	revForm := url.Values{"token": {issued.AccessToken}}
	revReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/oauth/revoke", strings.NewReader(revForm.Encode()))
	revReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revReq.SetBasicAuth("conf-client", "conf-secret")
	revResp, err := http.DefaultClient.Do(revReq)
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	revResp.Body.Close()
	if revResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on revoke, got %d", revResp.StatusCode)
	}

	if _, err := oauthSrv.ValidateAccessToken(context.Background(), issued.AccessToken); err == nil {
		t.Fatal("expected revoked token to fail ValidateAccessToken")
	}
}

func TestPasswordAndRefreshTokenRotation(t *testing.T) {
	oauthSrv, ts, _ := setupTestServer(t)

	form := url.Values{
		"grant_type": {"password"},
		"username":   {"alice"},
		"password":   {"correct-horse"},
		"scope":      {"read write"},
	}
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("conf-client", "conf-secret")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("password grant: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}

	var first struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&first)
	if first.AccessToken == "" || first.RefreshToken == "" {
		t.Fatalf("expected access and refresh token, got %+v", first)
	}

	// Refresh with narrowed scope "read".
	refreshForm := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {first.RefreshToken},
		"scope":         {"read"},
	}
	refReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/oauth/token", strings.NewReader(refreshForm.Encode()))
	refReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	refReq.SetBasicAuth("conf-client", "conf-secret")

	refResp, err := http.DefaultClient.Do(refReq)
	if err != nil {
		t.Fatalf("refresh grant: %v", err)
	}
	defer refResp.Body.Close()
	if refResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on refresh, got %d", refResp.StatusCode)
	}

	var rotated struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		Scope        string `json:"scope"`
	}
	_ = json.NewDecoder(refResp.Body).Decode(&rotated)
	if rotated.Scope != "read" {
		t.Fatalf("expected narrowed scope 'read', got %q", rotated.Scope)
	}
	if rotated.RefreshToken == first.RefreshToken {
		t.Fatal("expected refresh token rotation")
	}

	// Old access token must be revoked after rotation.
	if _, err := oauthSrv.ValidateAccessToken(context.Background(), first.AccessToken); err == nil {
		t.Fatal("expected old access token to be revoked after refresh")
	}
	// New access token must be valid.
	if _, err := oauthSrv.ValidateAccessToken(context.Background(), rotated.AccessToken); err != nil {
		t.Fatalf("expected rotated access token to be valid: %v", err)
	}
}
