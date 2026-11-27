package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/johanastborg/GoAuth2"
	"github.com/johanastborg/GoAuth2/middleware"
	"github.com/johanastborg/GoAuth2/store/memory"
	redisstore "github.com/johanastborg/GoAuth2/store/redis"
)

type demoUser struct {
	ID       string
	Username string
	Password string
	Email    string
}

var demoUsers = map[string]demoUser{
	"alice": {
		ID:       "user-alice-001",
		Username: "alice",
		Password: "password123",
		Email:    "alice@example.com",
	},
	"bob": {
		ID:       "user-bob-002",
		Username: "bob",
		Password: "secret456",
		Email:    "bob@example.com",
	},
}

func main() {
	addr := flag.String("addr", envOrDefault("LISTEN_ADDR", ":8080"), "HTTP server listen address")
	backend := flag.String("backend", envOrDefault("STORE_BACKEND", "redis"), "Storage backend: redis or memory")
	redisAddr := flag.String("redis-addr", envOrDefault("REDIS_ADDR", "localhost:6379"), "Redis server address")
	redisPassword := flag.String("redis-password", os.Getenv("REDIS_PASSWORD"), "Redis password")
	redisDB := flag.Int("redis-db", envIntOrDefault("REDIS_DB", 0), "Redis database number")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var (
		tokenStore goauth2.Store
		pingFn     func(context.Context) error
		closeFn    func() error
	)

	switch *backend {
	case "redis":
		rs := redisstore.NewFromAddr(*redisAddr, *redisPassword, *redisDB)
		pingCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := rs.Ping(pingCtx)
		cancel()
		if err != nil {
			log.Fatalf("failed to connect to Redis at %s: %v (start Redis or pass -backend memory)", *redisAddr, err)
		}
		log.Printf("connected to Redis backend at %s (db=%d)", *redisAddr, *redisDB)
		tokenStore = rs
		pingFn = rs.Ping
		closeFn = rs.Close
	case "memory":
		log.Printf("using in-memory storage backend")
		tokenStore = memory.New()
		pingFn = func(context.Context) error { return nil }
		closeFn = func() error { return nil }
	default:
		log.Fatalf("unsupported storage backend %q (expected 'redis' or 'memory')", *backend)
	}
	defer func() { _ = closeFn() }()

	if err := seedDemoClients(ctx, tokenStore, *addr); err != nil {
		log.Fatalf("failed to seed demo OAuth 2.0 clients: %v", err)
	}

	oauthServer := goauth2.NewServer(tokenStore, goauth2.Config{
		Issuer:          "http://localhost:8080",
		AuthCodeTTL:     5 * time.Minute,
		AccessTokenTTL:  1 * time.Hour,
		RefreshTokenTTL: 7 * 24 * time.Hour,
		UserAuthorizationHandler: func(w http.ResponseWriter, r *http.Request) (string, error) {
			// 1. Check HTTP Basic Auth (convenient for CLI / curl testing).
			if user, pass, ok := r.BasicAuth(); ok {
				if u, valid := verifyDemoUser(user, pass); valid {
					return u.ID, nil
				}
				return "", goauth2.ErrAccessDenied.WithDescription("Invalid user credentials.")
			}

			// 2. Check submitted login form fields on POST /oauth/authorize.
			if r.Method == http.MethodPost {
				if r.PostForm.Get("deny") == "true" {
					return "", goauth2.ErrAccessDenied.WithDescription("User denied authorization.")
				}
				user := r.PostForm.Get("username")
				pass := r.PostForm.Get("password")
				if u, valid := verifyDemoUser(user, pass); valid {
					return u.ID, nil
				}
				renderAuthorizeForm(w, r, "Invalid username or password.")
				return "", nil
			}

			// 3. Render interactive HTML login + consent form for browser flows.
			renderAuthorizeForm(w, r, "")
			return "", nil
		},
		PasswordAuthorizationHandler: func(_ context.Context, _, username, password string) (string, error) {
			if u, valid := verifyDemoUser(username, password); valid {
				return u.ID, nil
			}
			return "", goauth2.ErrInvalidGrant
		},
	})

	mux := http.NewServeMux()

	// Mount standard OAuth 2.0 endpoints:
	//   GET/POST /oauth/authorize
	//   POST     /oauth/token
	//   POST     /oauth/revoke
	//   POST     /oauth/introspect
	oauthServer.RegisterRoutes(mux, "/oauth")

	// Health check endpoint.
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		if err := pingFn(r.Context()); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"status":  "unhealthy",
				"backend": *backend,
				"error":   err.Error(),
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"backend": *backend,
		})
	})

	// Demo OAuth 2.0 client redirect callback endpoint.
	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if errCode := q.Get("error"); errCode != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error":             errCode,
				"error_description": q.Get("error_description"),
				"state":             q.Get("state"),
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"message": "Authorization code received. Exchange it at POST /oauth/token.",
			"code":    q.Get("code"),
			"state":   q.Get("state"),
		})
	})

	// Protected API endpoints using GoAuth2 middleware.
	mux.Handle("GET /api/profile", middleware.Protect(oauthServer, "profile")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := middleware.TokenFromContext(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{
			"user_id":    tok.UserID,
			"client_id":  tok.ClientID,
			"scopes":     tok.Scopes,
			"expires_at": tok.AccessExpiresAt.UTC().Format(time.RFC3339),
		})
	})))

	mux.Handle("POST /api/items", middleware.Protect(oauthServer, "write")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := middleware.TokenFromContext(r.Context())
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		writeJSON(w, http.StatusCreated, map[string]any{
			"status":     "created",
			"created_by": tok.UserID,
			"client_id":  tok.ClientID,
			"item":       body,
		})
	})))

	mux.Handle("GET /api/admin", middleware.Protect(oauthServer, "admin")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := middleware.TokenFromContext(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{
			"message":   "Welcome to the admin endpoint.",
			"client_id": tok.ClientID,
			"scopes":    tok.Scopes,
		})
	})))

	srv := &http.Server{
		Addr:              *addr,
		Handler:           loggingMiddleware(mux),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Printf("GoAuth2 example server listening on http://localhost%s (backend=%s)", *addr, *backend)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("HTTP server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("shutting down HTTP server...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}

func seedDemoClients(ctx context.Context, store goauth2.Store, listenAddr string) error {
	callbackURL := "http://localhost:8080/callback"
	if len(listenAddr) > 0 && listenAddr[0] == ':' {
		callbackURL = "http://localhost" + listenAddr + "/callback"
	}

	clients := []*goauth2.Client{
		{
			ID:           "confidential-client",
			Secret:       "confidential-secret",
			RedirectURIs: []string{callbackURL},
			AllowedGrants: []goauth2.GrantType{
				goauth2.GrantAuthorizationCode,
				goauth2.GrantClientCredentials,
				goauth2.GrantRefreshToken,
				goauth2.GrantPassword,
			},
			AllowedScopes: []string{"read", "write", "profile"},
			Public:        false,
		},
		{
			ID:           "public-spa-client",
			RedirectURIs: []string{callbackURL},
			AllowedGrants: []goauth2.GrantType{
				goauth2.GrantAuthorizationCode,
				goauth2.GrantRefreshToken,
			},
			AllowedScopes: []string{"read", "profile"},
			Public:        true,
		},
		{
			ID:     "admin-service",
			Secret: "admin-secret",
			AllowedGrants: []goauth2.GrantType{
				goauth2.GrantClientCredentials,
			},
			AllowedScopes: []string{"read", "write", "admin"},
			Public:        false,
		},
	}

	for _, c := range clients {
		if err := store.SaveClient(ctx, c); err != nil {
			return err
		}
	}
	return nil
}

func verifyDemoUser(username, password string) (demoUser, bool) {
	u, exists := demoUsers[username]
	if !exists {
		return demoUser{}, false
	}
	if subtle.ConstantTimeCompare([]byte(u.Password), []byte(password)) != 1 {
		return demoUser{}, false
	}
	return u, true
}

func renderAuthorizeForm(w http.ResponseWriter, r *http.Request, errMsg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	errHTML := ""
	if errMsg != "" {
		errHTML = fmt.Sprintf(`<p style="color:#b91c1c;">%s</p>`, html.EscapeString(errMsg))
	}
	clientID := html.EscapeString(r.Form.Get("client_id"))
	scope := html.EscapeString(r.Form.Get("scope"))
	action := html.EscapeString(r.URL.RequestURI())

	_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Authorize Application</title></head>
<body style="font-family:system-ui,sans-serif;max-width:420px;margin:3rem auto;padding:1.5rem;border:1px solid #ddd;border-radius:8px;">
  <h2>Authorize <code>%s</code></h2>
  <p>Requested scopes: <code>%s</code></p>
  %s
  <form method="POST" action="%s">
    <label>Username<br><input name="username" value="alice" style="width:100%%;margin:4px 0 12px;"></label><br>
    <label>Password<br><input type="password" name="password" value="password123" style="width:100%%;margin:4px 0 16px;"></label><br>
    <button type="submit">Approve</button>
    <button type="submit" name="deny" value="true">Deny</button>
  </form>
</body>
</html>`, clientID, scope, errHTML, action)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(payload)
}

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("%s %s (%s)", r.Method, r.URL.Path, time.Since(start).Round(time.Microsecond))
	})
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envIntOrDefault(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}
