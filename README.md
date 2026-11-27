# GoAuth2

**GoAuth2** is an idiomatic OAuth 2.0 authorization library, `net/http` resource-server middleware, and pluggable storage layer (Redis & in-memory) written in Go.

## Features

- **OAuth 2.0 Grants & Specifications**
  - **Authorization Code Grant** (`RFC 6749 §4.1`) with atomic single-use authorization codes
  - **PKCE (`S256` & `plain`)** (`RFC 7636`), enforced by default for public clients
  - **Client Credentials Grant** (`RFC 6749 §4.4`)
  - **Refresh Token Grant** (`RFC 6749 §6`) with automatic refresh token rotation & scope narrowing
  - **Resource Owner Password Credentials Grant** (`RFC 6749 §4.3`, opt-in via callback)
  - **Token Revocation** (`POST /oauth/revoke`, `RFC 7009`)
  - **Token Introspection** (`POST /oauth/introspect`, `RFC 7662`)
- **HTTP Server Middleware (`middleware`)**
  - Standard `func(http.Handler) http.Handler` compatible with `net/http`, Go 1.22+ `http.ServeMux`, `chi`, etc.
  - `BearerAuth`, `RequireScopes`, `RequireAnyScope`, and `Protect` with `RFC 6750` `WWW-Authenticate` challenges
- **Pluggable Storage Backends (`goauth2.Store`)**
  - **Redis (`store/redis`)**: Powered by `github.com/redis/go-redis/v9` with native Redis key TTLs, transactional pipelines, and atomic `GETDEL` single-use authorization code consumption
  - **In-Memory (`store/memory`)**: Concurrency-safe store for unit tests and local prototyping

---

## Project Layout

```text
.
├── errors.go                   # RFC 6749 OAuthError definitions
├── models.go                   # Client, AuthCode, Token, GrantType, scope helpers
├── pkce.go                     # Crypto-random token generator & RFC 7636 PKCE (S256/plain)
├── server.go                   # OAuth 2.0 HTTP handlers (/authorize, /token, /revoke, /introspect)
├── store.go                    # Pluggable Store & TokenValidator interfaces
├── middleware/
│   └── middleware.go           # RFC 6750 Bearer token & scope enforcement middleware
├── store/
│   ├── memory/memory.go        # Thread-safe in-memory Store
│   └── redis/redis.go          # Redis Store (go-redis/v9)
└── examples/
    └── server/main.go          # Complete HTTP server example with Redis backend
```

---

## Installation

```bash
go get github.com/johanastborg/GoAuth2
```

---

## Library & Middleware Usage

```go
package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"

	"github.com/johanastborg/GoAuth2"
	"github.com/johanastborg/GoAuth2/middleware"
	redisstore "github.com/johanastborg/GoAuth2/store/redis"
)

func main() {
	ctx := context.Background()

	// 1. Connect to Redis storage backend (supports standalone, Sentinel, or Cluster via redisstore.New).
	store := redisstore.NewFromAddr("localhost:6379", "", 0)
	defer store.Close()

	// 2. Register an OAuth 2.0 client.
	_ = store.SaveClient(ctx, &goauth2.Client{
		ID:            "my-service",
		Secret:        "super-secret",
		AllowedGrants: []goauth2.GrantType{goauth2.GrantClientCredentials},
		AllowedScopes: []string{"read", "write"},
	})

	// 3. Create the OAuth 2.0 server and mount /oauth/* endpoints.
	oauthSrv := goauth2.NewServer(store, goauth2.Config{
		Issuer: "http://localhost:8080",
	})

	mux := http.NewServeMux()
	oauthSrv.RegisterRoutes(mux, "/oauth")

	// 4. Protect API endpoints with Bearer authentication + required scopes.
	mux.Handle("GET /api/data", middleware.Protect(oauthSrv, "read")(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok, _ := middleware.TokenFromContext(r.Context())
			_ = json.NewEncoder(w).Encode(map[string]any{
				"client_id": tok.ClientID,
				"scopes":    tok.Scopes,
			})
		}),
	))

	log.Fatal(http.ListenAndServe(":8080", mux))
}
```

---

## Running the Example HTTP Server with Redis

### 1. Start Redis

Using a local `redis-server`:

```bash
redis-server --port 6379
```

Or via Docker:

```bash
docker run --rm -p 6379:6379 redis:7-alpine
```

### 2. Start the GoAuth2 Example Server

```bash
go run ./examples/server -addr :8080 -backend redis -redis-addr localhost:6379
```

*(Tip: Pass `-backend memory` to try the server without Redis, or configure via environment variables `LISTEN_ADDR`, `STORE_BACKEND`, `REDIS_ADDR`, `REDIS_PASSWORD`, `REDIS_DB`.)*

### Pre-seeded Demo Credentials

| Entity | Identifier | Secret / Password | Allowed Grants | Allowed Scopes |
| :--- | :--- | :--- | :--- | :--- |
| Confidential Client | `confidential-client` | `confidential-secret` | `authorization_code`, `client_credentials`, `refresh_token`, `password` | `read`, `write`, `profile` |
| Public SPA Client | `public-spa-client` | *(none — PKCE required)* | `authorization_code`, `refresh_token` | `read`, `profile` |
| Admin Service Client | `admin-service` | `admin-secret` | `client_credentials` | `read`, `write`, `admin` |
| Demo User | `alice` | `password123` | Resource owner (`user-alice-001`) | — |
| Demo User | `bob` | `secret456` | Resource owner (`user-bob-002`) | — |

---

## `curl` Examples

### 1. Health Check

```bash
curl -s http://localhost:8080/health
```

```json
{
  "backend": "redis",
  "status": "ok"
}
```

---

### 2. Client Credentials Grant (`grant_type=client_credentials`)

Exchange client credentials for a machine-to-machine Bearer access token:

```bash
curl -s -X POST http://localhost:8080/oauth/token \
  -u confidential-client:confidential-secret \
  -d "grant_type=client_credentials" \
  -d "scope=read write"
```

Example response:

```json
{"access_token":"...","token_type":"Bearer","expires_in":3600,"scope":"read write"}
```

---

### 3. Authorization Code Grant with PKCE (`S256`)

#### Step 3a: Generate PKCE `code_verifier` and `code_challenge`

Using RFC 7636 Appendix B test vector (or generate your own):

```bash
CODE_VERIFIER="dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
CODE_CHALLENGE="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
```

*(To generate fresh values dynamically with OpenSSL:)*

```bash
CODE_VERIFIER=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
CODE_CHALLENGE=$(printf "%s" "$CODE_VERIFIER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
```

#### Step 3b: Request an Authorization Code (`/oauth/authorize`)

Authenticate as demo user `alice:password123` and follow the `302 Found` redirect to `/callback`:

```bash
AUTH_RESPONSE=$(curl -s -L -u alice:password123 \
  "http://localhost:8080/oauth/authorize?response_type=code&client_id=confidential-client&redirect_uri=http://localhost:8080/callback&scope=read+write+profile&state=xyz123&code_challenge=${CODE_CHALLENGE}&code_challenge_method=S256")

echo "$AUTH_RESPONSE"
```

Example `/callback` output:

```json
{
  "code": "8x9Lm...",
  "message": "Authorization code received. Exchange it at POST /oauth/token.",
  "state": "xyz123"
}
```

#### Step 3c: Exchange the Authorization Code for Access & Refresh Tokens (`/oauth/token`)

```bash
AUTH_CODE=$(echo "$AUTH_RESPONSE" | python3 -c 'import sys,json; print(json.load(sys.stdin)["code"])')

TOKEN_RESPONSE=$(curl -s -X POST http://localhost:8080/oauth/token \
  -u confidential-client:confidential-secret \
  -d "grant_type=authorization_code" \
  -d "code=${AUTH_CODE}" \
  -d "redirect_uri=http://localhost:8080/callback" \
  -d "code_verifier=${CODE_VERIFIER}")

echo "$TOKEN_RESPONSE"

ACCESS_TOKEN=$(echo "$TOKEN_RESPONSE" | python3 -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')
REFRESH_TOKEN=$(echo "$TOKEN_RESPONSE" | python3 -c 'import sys,json; print(json.load(sys.stdin)["refresh_token"])')
```

---

### 4. Calling Protected API Endpoints (Middleware)

#### Valid Token & Scope (`200 OK` / `201 Created`)

```bash
# Requires "profile" scope
curl -s http://localhost:8080/api/profile \
  -H "Authorization: Bearer ${ACCESS_TOKEN}"

# Requires "write" scope
curl -s -X POST http://localhost:8080/api/items \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"name": "Mechanical Keyboard", "qty": 1}'
```

#### Missing Token (`401 Unauthorized`)

```bash
curl -i http://localhost:8080/api/profile
```

```http
HTTP/1.1 401 Unauthorized
Www-Authenticate: Bearer realm="api"
Content-Type: application/json;charset=UTF-8

{"error":"unauthorized","error_description":"Missing bearer access token."}
```

#### Insufficient Scope (`403 Forbidden`)

`confidential-client` tokens do not carry the `admin` scope:

```bash
curl -i http://localhost:8080/api/admin \
  -H "Authorization: Bearer ${ACCESS_TOKEN}"
```

```http
HTTP/1.1 403 Forbidden
Www-Authenticate: Bearer error="insufficient_scope", scope="admin"
Content-Type: application/json;charset=UTF-8

{"error":"insufficient_scope","error_description":"Token requires scope(s): admin"}
```

Whereas `admin-service` with the `admin` scope succeeds:

```bash
ADMIN_TOKEN=$(curl -s -X POST http://localhost:8080/oauth/token \
  -u admin-service:admin-secret \
  -d "grant_type=client_credentials" \
  -d "scope=admin" | python3 -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')

curl -s http://localhost:8080/api/admin \
  -H "Authorization: Bearer ${ADMIN_TOKEN}"
```

---

### 5. Resource Owner Password Grant (`grant_type=password`)

```bash
curl -s -X POST http://localhost:8080/oauth/token \
  -u confidential-client:confidential-secret \
  -d "grant_type=password" \
  -d "username=alice" \
  -d "password=password123" \
  -d "scope=read profile"
```

---

### 6. Refresh Token Grant with Rotation (`grant_type=refresh_token`)

Rotate the refresh token and optionally narrow scopes:

```bash
ROTATED_RESPONSE=$(curl -s -X POST http://localhost:8080/oauth/token \
  -u confidential-client:confidential-secret \
  -d "grant_type=refresh_token" \
  -d "refresh_token=${REFRESH_TOKEN}" \
  -d "scope=read profile")

echo "$ROTATED_RESPONSE"
NEW_ACCESS_TOKEN=$(echo "$ROTATED_RESPONSE" | python3 -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')
```

---

### 7. Token Introspection (`POST /oauth/introspect`, RFC 7662)

```bash
curl -s -X POST http://localhost:8080/oauth/introspect \
  -u confidential-client:confidential-secret \
  -d "token=${NEW_ACCESS_TOKEN}"
```

```json
{
  "active": true,
  "scope": "read profile",
  "client_id": "confidential-client",
  "username": "user-alice-001",
  "sub": "user-alice-001",
  "token_type": "Bearer",
  "exp": 1795774000,
  "iat": 1795770400,
  "iss": "http://localhost:8080"
}
```

---

### 8. Token Revocation (`POST /oauth/revoke`, RFC 7009)

Revoke an access or refresh token and verify that subsequent API calls fail with `401 Unauthorized`:

```bash
curl -i -X POST http://localhost:8080/oauth/revoke \
  -u confidential-client:confidential-secret \
  -d "token=${NEW_ACCESS_TOKEN}"

curl -i http://localhost:8080/api/profile \
  -H "Authorization: Bearer ${NEW_ACCESS_TOKEN}"
```

---

## Running Tests

Run all unit and integration tests (including the ephemeral `redis-server` integration tests and Go race detector):

```bash
go test -race -v ./...
```

---

## License

MIT License — see [LICENSE](LICENSE).
