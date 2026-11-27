package goauth2

import "context"

// ClientStore persists and retrieves OAuth 2.0 client registrations.
type ClientStore interface {
	GetClient(ctx context.Context, id string) (*Client, error)
	SaveClient(ctx context.Context, client *Client) error
	DeleteClient(ctx context.Context, id string) error
}

// AuthCodeStore persists and atomically consumes OAuth 2.0 authorization codes.
type AuthCodeStore interface {
	SaveAuthCode(ctx context.Context, code *AuthCode) error
	// ConsumeAuthCode retrieves and deletes the authorization code in a single atomic operation
	// to enforce RFC 6749 Section 4.1.2 single-use semantics.
	ConsumeAuthCode(ctx context.Context, code string) (*AuthCode, error)
}

// TokenStore persists, looks up, and revokes OAuth 2.0 access and refresh tokens.
type TokenStore interface {
	SaveToken(ctx context.Context, token *Token) error
	GetByAccessToken(ctx context.Context, accessToken string) (*Token, error)
	GetByRefreshToken(ctx context.Context, refreshToken string) (*Token, error)
	RevokeAccessToken(ctx context.Context, accessToken string) error
	RevokeRefreshToken(ctx context.Context, refreshToken string) error
}

// Store combines ClientStore, AuthCodeStore, and TokenStore for full OAuth 2.0 server operation.
type Store interface {
	ClientStore
	AuthCodeStore
	TokenStore
}

// TokenValidator validates a bearer access token and returns its associated Token metadata.
// *Server implements TokenValidator out of the box.
type TokenValidator interface {
	ValidateAccessToken(ctx context.Context, accessToken string) (*Token, error)
}
