package middleware

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/johanastborg/GoAuth2"
)

type contextKey struct{}

// TokenFromContext extracts the authenticated *goauth2.Token placed into ctx by BearerAuth.
func TokenFromContext(ctx context.Context) (*goauth2.Token, bool) {
	tok, ok := ctx.Value(contextKey{}).(*goauth2.Token)
	return tok, ok && tok != nil
}

// ContextWithToken returns a new context carrying tok (useful in unit tests).
func ContextWithToken(ctx context.Context, tok *goauth2.Token) context.Context {
	return context.WithValue(ctx, contextKey{}, tok)
}

// Option configures BearerAuth behavior.
type Option func(*config)

type config struct {
	realm           string
	allowQueryParam bool
}

// WithRealm sets the realm attribute in WWW-Authenticate challenges (default: "api").
func WithRealm(realm string) Option {
	return func(c *config) {
		if realm != "" {
			c.realm = realm
		}
	}
}

// WithQueryTokenFallback enables reading ?access_token=... when no Authorization header is present.
// Disabled by default per RFC 6750 Section 2.3 security recommendations.
func WithQueryTokenFallback() Option {
	return func(c *config) {
		c.allowQueryParam = true
	}
}

// BearerAuth returns standard net/http middleware that validates OAuth 2.0 Bearer tokens (RFC 6750)
// using validator (e.g. *goauth2.Server) and attaches the *goauth2.Token to the request context.
func BearerAuth(validator goauth2.TokenValidator, opts ...Option) func(http.Handler) http.Handler {
	cfg := config{realm: "api"}
	for _, opt := range opts {
		opt(&cfg)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rawToken, malformed := extractBearerToken(r, cfg.allowQueryParam)
			if malformed {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm=%q, error="invalid_request", error_description="Malformed Authorization header"`, cfg.realm))
				writeErrorJSON(w, http.StatusBadRequest, "invalid_request", "Malformed Authorization header; expected 'Bearer <token>'.")
				return
			}
			if rawToken == "" {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm=%q`, cfg.realm))
				writeErrorJSON(w, http.StatusUnauthorized, "unauthorized", "Missing bearer access token.")
				return
			}

			tok, err := validator.ValidateAccessToken(r.Context(), rawToken)
			if err != nil {
				if errors.Is(err, goauth2.ErrNotFound) {
					w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm=%q, error="invalid_token", error_description="The access token is invalid, expired, or revoked"`, cfg.realm))
					writeErrorJSON(w, http.StatusUnauthorized, "invalid_token", "The access token is invalid, expired, or revoked.")
					return
				}
				writeErrorJSON(w, http.StatusInternalServerError, "server_error", "Failed to validate access token.")
				return
			}

			ctx := ContextWithToken(r.Context(), tok)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireScopes returns middleware that enforces that the authenticated token in context
// possesses all of the specified OAuth 2.0 scopes (returning 403 Forbidden otherwise).
func RequireScopes(scopes ...string) func(http.Handler) http.Handler {
	requiredScopeStr := goauth2.JoinScopes(scopes)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok, ok := TokenFromContext(r.Context())
			if !ok {
				w.Header().Set("WWW-Authenticate", `Bearer realm="api"`)
				writeErrorJSON(w, http.StatusUnauthorized, "unauthorized", "Missing authenticated token context.")
				return
			}
			if !tok.HasAllScopes(scopes...) {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer error="insufficient_scope", scope=%q`, requiredScopeStr))
				writeErrorJSON(w, http.StatusForbidden, "insufficient_scope", fmt.Sprintf("Token requires scope(s): %s", requiredScopeStr))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireAnyScope returns middleware enforcing that the authenticated token possesses at least one
// of the specified OAuth 2.0 scopes.
func RequireAnyScope(scopes ...string) func(http.Handler) http.Handler {
	requiredScopeStr := goauth2.JoinScopes(scopes)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok, ok := TokenFromContext(r.Context())
			if !ok {
				w.Header().Set("WWW-Authenticate", `Bearer realm="api"`)
				writeErrorJSON(w, http.StatusUnauthorized, "unauthorized", "Missing authenticated token context.")
				return
			}
			for _, s := range scopes {
				if tok.HasScope(s) {
					next.ServeHTTP(w, r)
					return
				}
			}
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer error="insufficient_scope", scope=%q`, requiredScopeStr))
			writeErrorJSON(w, http.StatusForbidden, "insufficient_scope", fmt.Sprintf("Token requires at least one of scope(s): %s", requiredScopeStr))
		})
	}
}

// Protect combines BearerAuth and (if scopes are provided) RequireScopes into a single middleware.
func Protect(validator goauth2.TokenValidator, scopes ...string) func(http.Handler) http.Handler {
	auth := BearerAuth(validator)
	if len(scopes) == 0 {
		return auth
	}
	scopeCheck := RequireScopes(scopes...)
	return func(next http.Handler) http.Handler {
		return auth(scopeCheck(next))
	}
}

func extractBearerToken(r *http.Request, allowQuery bool) (token string, malformed bool) {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if authHeader != "" {
		scheme, rest, found := strings.Cut(authHeader, " ")
		if !found || !strings.EqualFold(scheme, "Bearer") {
			return "", true
		}
		tok := strings.TrimSpace(rest)
		if tok == "" {
			return "", true
		}
		return tok, false
	}
	if allowQuery {
		if qTok := strings.TrimSpace(r.URL.Query().Get("access_token")); qTok != "" {
			return qTok, false
		}
	}
	return "", false
}

func writeErrorJSON(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             code,
		"error_description": desc,
	})
}
