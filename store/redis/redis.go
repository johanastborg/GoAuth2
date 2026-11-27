package redis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/johanastborg/GoAuth2"
	goredis "github.com/redis/go-redis/v9"
)

const defaultKeyPrefix = "goauth2:"

// Option configures a Redis Store.
type Option func(*Store)

// WithKeyPrefix sets a custom Redis key prefix (default: "goauth2:").
func WithKeyPrefix(prefix string) Option {
	return func(s *Store) {
		if prefix != "" {
			s.prefix = prefix
		}
	}
}

// WithNow overrides time.Now used when computing Redis key TTLs.
func WithNow(now func() time.Time) Option {
	return func(s *Store) {
		if now != nil {
			s.now = now
		}
	}
}

// Store is a Redis-backed implementation of goauth2.Store using go-redis/v9.
// Authorization codes and tokens are automatically expired via native Redis TTLs,
// and authorization codes are consumed atomically via GETDEL.
type Store struct {
	client goredis.UniversalClient
	prefix string
	now    func() time.Time
}

var _ goauth2.Store = (*Store)(nil)

// New creates a new Redis Store wrapping any go-redis UniversalClient
// (*redis.Client, *redis.ClusterClient, or FailoverClient).
func New(client goredis.UniversalClient, opts ...Option) *Store {
	s := &Store{
		client: client,
		prefix: defaultKeyPrefix,
		now:    time.Now,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// NewFromAddr creates a standalone Redis client for addr (e.g. "localhost:6379") and wraps it in a Store.
func NewFromAddr(addr, password string, db int, opts ...Option) *Store {
	rdb := goredis.NewClient(&goredis.Options{
		Addr:     addr,
		Password: password,
		DB:       db,
	})
	return New(rdb, opts...)
}

// Ping verifies connectivity to the underlying Redis server.
func (s *Store) Ping(ctx context.Context) error {
	return s.client.Ping(ctx).Err()
}

// Close closes the underlying Redis client connection pool.
func (s *Store) Close() error {
	return s.client.Close()
}

func (s *Store) clientKey(id string) string {
	return s.prefix + "client:" + id
}

func (s *Store) authCodeKey(code string) string {
	return s.prefix + "code:" + code
}

func (s *Store) accessTokenKey(token string) string {
	return s.prefix + "access:" + token
}

func (s *Store) refreshTokenKey(token string) string {
	return s.prefix + "refresh:" + token
}

func (s *Store) GetClient(ctx context.Context, id string) (*goauth2.Client, error) {
	raw, err := s.client.Get(ctx, s.clientKey(id)).Bytes()
	if err != nil {
		if errors.Is(err, goredis.Nil) {
			return nil, goauth2.ErrNotFound
		}
		return nil, fmt.Errorf("goauth2/redis: get client: %w", err)
	}
	var c goauth2.Client
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("goauth2/redis: unmarshal client: %w", err)
	}
	return &c, nil
}

func (s *Store) SaveClient(ctx context.Context, client *goauth2.Client) error {
	raw, err := json.Marshal(client)
	if err != nil {
		return fmt.Errorf("goauth2/redis: marshal client: %w", err)
	}
	if err := s.client.Set(ctx, s.clientKey(client.ID), raw, 0).Err(); err != nil {
		return fmt.Errorf("goauth2/redis: save client: %w", err)
	}
	return nil
}

func (s *Store) DeleteClient(ctx context.Context, id string) error {
	if err := s.client.Del(ctx, s.clientKey(id)).Err(); err != nil {
		return fmt.Errorf("goauth2/redis: delete client: %w", err)
	}
	return nil
}

func (s *Store) SaveAuthCode(ctx context.Context, code *goauth2.AuthCode) error {
	ttl := code.ExpiresAt.Sub(s.now())
	if ttl <= 0 {
		return nil
	}
	raw, err := json.Marshal(code)
	if err != nil {
		return fmt.Errorf("goauth2/redis: marshal auth code: %w", err)
	}
	if err := s.client.Set(ctx, s.authCodeKey(code.Code), raw, ttl).Err(); err != nil {
		return fmt.Errorf("goauth2/redis: save auth code: %w", err)
	}
	return nil
}

func (s *Store) ConsumeAuthCode(ctx context.Context, code string) (*goauth2.AuthCode, error) {
	raw, err := s.client.GetDel(ctx, s.authCodeKey(code)).Bytes()
	if err != nil {
		if errors.Is(err, goredis.Nil) {
			return nil, goauth2.ErrNotFound
		}
		return nil, fmt.Errorf("goauth2/redis: consume auth code: %w", err)
	}
	var ac goauth2.AuthCode
	if err := json.Unmarshal(raw, &ac); err != nil {
		return nil, fmt.Errorf("goauth2/redis: unmarshal auth code: %w", err)
	}
	return &ac, nil
}

func (s *Store) SaveToken(ctx context.Context, token *goauth2.Token) error {
	raw, err := json.Marshal(token)
	if err != nil {
		return fmt.Errorf("goauth2/redis: marshal token: %w", err)
	}

	now := s.now()
	pipe := s.client.TxPipeline()
	hasOps := false

	if token.AccessToken != "" {
		accessTTL := token.AccessExpiresAt.Sub(now)
		if accessTTL > 0 {
			pipe.Set(ctx, s.accessTokenKey(token.AccessToken), raw, accessTTL)
			hasOps = true
		}
	}
	if token.RefreshToken != "" && !token.RefreshExpiresAt.IsZero() {
		refreshTTL := token.RefreshExpiresAt.Sub(now)
		if refreshTTL > 0 {
			pipe.Set(ctx, s.refreshTokenKey(token.RefreshToken), raw, refreshTTL)
			hasOps = true
		}
	}

	if !hasOps {
		return nil
	}
	if _, err := pipe.Exec(ctx); err != nil {
		return fmt.Errorf("goauth2/redis: save token pipeline: %w", err)
	}
	return nil
}

func (s *Store) GetByAccessToken(ctx context.Context, accessToken string) (*goauth2.Token, error) {
	raw, err := s.client.Get(ctx, s.accessTokenKey(accessToken)).Bytes()
	if err != nil {
		if errors.Is(err, goredis.Nil) {
			return nil, goauth2.ErrNotFound
		}
		return nil, fmt.Errorf("goauth2/redis: get access token: %w", err)
	}
	var tok goauth2.Token
	if err := json.Unmarshal(raw, &tok); err != nil {
		return nil, fmt.Errorf("goauth2/redis: unmarshal access token: %w", err)
	}
	return &tok, nil
}

func (s *Store) GetByRefreshToken(ctx context.Context, refreshToken string) (*goauth2.Token, error) {
	raw, err := s.client.Get(ctx, s.refreshTokenKey(refreshToken)).Bytes()
	if err != nil {
		if errors.Is(err, goredis.Nil) {
			return nil, goauth2.ErrNotFound
		}
		return nil, fmt.Errorf("goauth2/redis: get refresh token: %w", err)
	}
	var tok goauth2.Token
	if err := json.Unmarshal(raw, &tok); err != nil {
		return nil, fmt.Errorf("goauth2/redis: unmarshal refresh token: %w", err)
	}
	return &tok, nil
}

func (s *Store) RevokeAccessToken(ctx context.Context, accessToken string) error {
	if accessToken == "" {
		return nil
	}
	if err := s.client.Del(ctx, s.accessTokenKey(accessToken)).Err(); err != nil {
		return fmt.Errorf("goauth2/redis: revoke access token: %w", err)
	}
	return nil
}

func (s *Store) RevokeRefreshToken(ctx context.Context, refreshToken string) error {
	if refreshToken == "" {
		return nil
	}
	if err := s.client.Del(ctx, s.refreshTokenKey(refreshToken)).Err(); err != nil {
		return fmt.Errorf("goauth2/redis: revoke refresh token: %w", err)
	}
	return nil
}
