package memory

import (
	"context"
	"slices"
	"sync"

	"github.com/johanastborg/GoAuth2"
)

// Store is an in-memory, concurrency-safe implementation of goauth2.Store.
type Store struct {
	mu            sync.RWMutex
	clients       map[string]*goauth2.Client
	authCodes     map[string]*goauth2.AuthCode
	accessTokens  map[string]*goauth2.Token
	refreshTokens map[string]*goauth2.Token
}

var _ goauth2.Store = (*Store)(nil)

// New creates an empty in-memory Store.
func New() *Store {
	return &Store{
		clients:       make(map[string]*goauth2.Client),
		authCodes:     make(map[string]*goauth2.AuthCode),
		accessTokens:  make(map[string]*goauth2.Token),
		refreshTokens: make(map[string]*goauth2.Token),
	}
}

func (s *Store) GetClient(_ context.Context, id string) (*goauth2.Client, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	c, ok := s.clients[id]
	if !ok {
		return nil, goauth2.ErrNotFound
	}
	return cloneClient(c), nil
}

func (s *Store) SaveClient(_ context.Context, client *goauth2.Client) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.clients[client.ID] = cloneClient(client)
	return nil
}

func (s *Store) DeleteClient(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.clients, id)
	return nil
}

func (s *Store) SaveAuthCode(_ context.Context, code *goauth2.AuthCode) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.authCodes[code.Code] = cloneAuthCode(code)
	return nil
}

func (s *Store) ConsumeAuthCode(_ context.Context, code string) (*goauth2.AuthCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ac, ok := s.authCodes[code]
	if !ok {
		return nil, goauth2.ErrNotFound
	}
	delete(s.authCodes, code)
	return cloneAuthCode(ac), nil
}

func (s *Store) SaveToken(_ context.Context, token *goauth2.Token) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cp := cloneToken(token)
	if cp.AccessToken != "" {
		s.accessTokens[cp.AccessToken] = cp
	}
	if cp.RefreshToken != "" {
		s.refreshTokens[cp.RefreshToken] = cp
	}
	return nil
}

func (s *Store) GetByAccessToken(_ context.Context, accessToken string) (*goauth2.Token, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	tok, ok := s.accessTokens[accessToken]
	if !ok {
		return nil, goauth2.ErrNotFound
	}
	return cloneToken(tok), nil
}

func (s *Store) GetByRefreshToken(_ context.Context, refreshToken string) (*goauth2.Token, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	tok, ok := s.refreshTokens[refreshToken]
	if !ok {
		return nil, goauth2.ErrNotFound
	}
	return cloneToken(tok), nil
}

func (s *Store) RevokeAccessToken(_ context.Context, accessToken string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.accessTokens, accessToken)
	return nil
}

func (s *Store) RevokeRefreshToken(_ context.Context, refreshToken string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.refreshTokens, refreshToken)
	return nil
}

func cloneClient(c *goauth2.Client) *goauth2.Client {
	cp := *c
	cp.RedirectURIs = slices.Clone(c.RedirectURIs)
	cp.AllowedGrants = slices.Clone(c.AllowedGrants)
	cp.AllowedScopes = slices.Clone(c.AllowedScopes)
	return &cp
}

func cloneAuthCode(ac *goauth2.AuthCode) *goauth2.AuthCode {
	cp := *ac
	cp.Scopes = slices.Clone(ac.Scopes)
	return &cp
}

func cloneToken(t *goauth2.Token) *goauth2.Token {
	cp := *t
	cp.Scopes = slices.Clone(t.Scopes)
	return &cp
}
