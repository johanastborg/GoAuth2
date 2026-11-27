package goauth2

import (
	"crypto/subtle"
	"slices"
	"strings"
	"time"
)

// GrantType represents an OAuth 2.0 authorization grant type (RFC 6749).
type GrantType string

const (
	GrantAuthorizationCode GrantType = "authorization_code"
	GrantClientCredentials GrantType = "client_credentials"
	GrantRefreshToken      GrantType = "refresh_token"
	GrantPassword          GrantType = "password"
)

// ResponseType represents an OAuth 2.0 authorization endpoint response_type.
type ResponseType string

const (
	ResponseTypeCode ResponseType = "code"
)

// CodeChallengeMethod represents a PKCE code challenge method (RFC 7636).
type CodeChallengeMethod string

const (
	CodeChallengePlain CodeChallengeMethod = "plain"
	CodeChallengeS256  CodeChallengeMethod = "S256"
)

// Client represents a registered OAuth 2.0 client application.
type Client struct {
	ID            string      `json:"id"`
	Secret        string      `json:"secret,omitempty"`
	RedirectURIs  []string    `json:"redirect_uris,omitempty"`
	AllowedGrants []GrantType `json:"allowed_grants"`
	AllowedScopes []string    `json:"allowed_scopes,omitempty"`
	Public        bool        `json:"public"`
}

// SupportsGrant reports whether the client is permitted to use the given grant type.
func (c *Client) SupportsGrant(grant GrantType) bool {
	return slices.Contains(c.AllowedGrants, grant)
}

// AllowsRedirectURI reports whether the given URI is registered for the client.
func (c *Client) AllowsRedirectURI(uri string) bool {
	if uri == "" {
		return false
	}
	return slices.Contains(c.RedirectURIs, uri)
}

// VerifySecret compares a provided secret against the client's secret in constant time.
func (c *Client) VerifySecret(secret string) bool {
	if c.Public {
		return true
	}
	if c.Secret == "" || secret == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Secret), []byte(secret)) == 1
}

// ResolveScopes validates requested scopes against AllowedScopes.
// If requested is empty, AllowedScopes are returned as the default scope set.
func (c *Client) ResolveScopes(requested []string) ([]string, bool) {
	if len(requested) == 0 {
		out := make([]string, len(c.AllowedScopes))
		copy(out, c.AllowedScopes)
		return out, true
	}
	if len(c.AllowedScopes) == 0 {
		return nil, false
	}
	seen := make(map[string]struct{}, len(requested))
	resolved := make([]string, 0, len(requested))
	for _, s := range requested {
		if !slices.Contains(c.AllowedScopes, s) {
			return nil, false
		}
		if _, exists := seen[s]; !exists {
			seen[s] = struct{}{}
			resolved = append(resolved, s)
		}
	}
	return resolved, true
}

// AuthCode represents a single-use OAuth 2.0 authorization code.
type AuthCode struct {
	Code                string              `json:"code"`
	ClientID            string              `json:"client_id"`
	UserID              string              `json:"user_id"`
	RedirectURI         string              `json:"redirect_uri"`
	Scopes              []string            `json:"scopes,omitempty"`
	CodeChallenge       string              `json:"code_challenge,omitempty"`
	CodeChallengeMethod CodeChallengeMethod `json:"code_challenge_method,omitempty"`
	ExpiresAt           time.Time           `json:"expires_at"`
	CreatedAt           time.Time           `json:"created_at"`
}

// IsExpired reports whether the authorization code has expired at time now.
func (ac *AuthCode) IsExpired(now time.Time) bool {
	return !now.Before(ac.ExpiresAt)
}

// Token represents an issued OAuth 2.0 access token (and optional refresh token).
type Token struct {
	AccessToken      string    `json:"access_token"`
	TokenType        string    `json:"token_type"`
	RefreshToken     string    `json:"refresh_token,omitempty"`
	ClientID         string    `json:"client_id"`
	UserID           string    `json:"user_id,omitempty"`
	Scopes           []string  `json:"scopes,omitempty"`
	AccessExpiresAt  time.Time `json:"access_expires_at"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

// IsAccessExpired reports whether the access token has expired at time now.
func (t *Token) IsAccessExpired(now time.Time) bool {
	return !now.Before(t.AccessExpiresAt)
}

// IsRefreshExpired reports whether the refresh token is missing or expired at time now.
func (t *Token) IsRefreshExpired(now time.Time) bool {
	if t.RefreshToken == "" || t.RefreshExpiresAt.IsZero() {
		return true
	}
	return !now.Before(t.RefreshExpiresAt)
}

// HasScope reports whether the token grants the given scope.
func (t *Token) HasScope(scope string) bool {
	return slices.Contains(t.Scopes, scope)
}

// HasAllScopes reports whether the token grants every scope in required.
func (t *Token) HasAllScopes(required ...string) bool {
	for _, s := range required {
		if !t.HasScope(s) {
			return false
		}
	}
	return true
}

// ParseScopes splits a space-delimited OAuth 2.0 scope string into individual scopes.
func ParseScopes(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	return strings.Fields(raw)
}

// JoinScopes joins a slice of scopes into a space-delimited OAuth 2.0 scope string.
func JoinScopes(scopes []string) string {
	return strings.Join(scopes, " ")
}
