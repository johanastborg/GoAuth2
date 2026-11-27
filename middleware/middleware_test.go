package middleware_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/johanastborg/GoAuth2"
	"github.com/johanastborg/GoAuth2/middleware"
	"github.com/johanastborg/GoAuth2/store/memory"
)

func TestProtectMiddleware(t *testing.T) {
	st := memory.New()
	srv := goauth2.NewServer(st, goauth2.Config{})

	now := time.Now()
	validToken := &goauth2.Token{
		AccessToken:     "tok-read-only",
		TokenType:       "Bearer",
		ClientID:        "client-1",
		UserID:          "user-42",
		Scopes:          []string{"read"},
		AccessExpiresAt: now.Add(time.Hour),
		CreatedAt:       now,
	}
	adminToken := &goauth2.Token{
		AccessToken:     "tok-admin",
		TokenType:       "Bearer",
		ClientID:        "client-1",
		UserID:          "user-1",
		Scopes:          []string{"read", "admin"},
		AccessExpiresAt: now.Add(time.Hour),
		CreatedAt:       now,
	}
	_ = st.SaveToken(context.Background(), validToken)
	_ = st.SaveToken(context.Background(), adminToken)

	handler := middleware.Protect(srv, "read", "admin")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := middleware.TokenFromContext(r.Context())
		if !ok {
			t.Fatal("expected token in request context")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(tok.UserID))
	}))

	t.Run("missing token returns 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/admin", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
		if !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Bearer") {
			t.Fatalf("expected WWW-Authenticate Bearer header, got %q", rec.Header().Get("WWW-Authenticate"))
		}
	})

	t.Run("malformed authorization header returns 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/admin", nil)
		req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
	})

	t.Run("unknown token returns 401 invalid_token", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/admin", nil)
		req.Header.Set("Authorization", "Bearer unknown-token")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
		if !strings.Contains(rec.Header().Get("WWW-Authenticate"), `error="invalid_token"`) {
			t.Fatalf("expected invalid_token challenge, got %q", rec.Header().Get("WWW-Authenticate"))
		}
	})

	t.Run("insufficient scope returns 403", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/admin", nil)
		req.Header.Set("Authorization", "Bearer tok-read-only")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", rec.Code)
		}
		if !strings.Contains(rec.Header().Get("WWW-Authenticate"), `error="insufficient_scope"`) {
			t.Fatalf("expected insufficient_scope challenge, got %q", rec.Header().Get("WWW-Authenticate"))
		}
	})

	t.Run("sufficient scopes succeed and inject token context", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/admin", nil)
		req.Header.Set("Authorization", "Bearer tok-admin")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if rec.Body.String() != "user-1" {
			t.Fatalf("expected body 'user-1', got %q", rec.Body.String())
		}
	})
}

func TestQueryTokenFallbackAndAnyScope(t *testing.T) {
	st := memory.New()
	srv := goauth2.NewServer(st, goauth2.Config{})

	now := time.Now()
	_ = st.SaveToken(context.Background(), &goauth2.Token{
		AccessToken:     "query-tok",
		TokenType:       "Bearer",
		ClientID:        "c1",
		Scopes:          []string{"metrics"},
		AccessExpiresAt: now.Add(time.Hour),
		CreatedAt:       now,
	})

	h := middleware.BearerAuth(srv, middleware.WithQueryTokenFallback())(
		middleware.RequireAnyScope("admin", "metrics")(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}),
		),
	)

	req := httptest.NewRequest(http.MethodGet, "/metrics?access_token=query-tok", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rec.Code)
	}
}
