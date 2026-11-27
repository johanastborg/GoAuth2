package memory_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/johanastborg/GoAuth2"
	"github.com/johanastborg/GoAuth2/store/memory"
)

func TestMemoryStoreLifecycle(t *testing.T) {
	ctx := context.Background()
	st := memory.New()

	client := &goauth2.Client{
		ID:            "c1",
		Secret:        "s1",
		RedirectURIs:  []string{"http://localhost/cb"},
		AllowedGrants: []goauth2.GrantType{goauth2.GrantAuthorizationCode},
		AllowedScopes: []string{"read"},
	}
	if err := st.SaveClient(ctx, client); err != nil {
		t.Fatalf("SaveClient: %v", err)
	}
	gotClient, err := st.GetClient(ctx, "c1")
	if err != nil || gotClient.ID != "c1" {
		t.Fatalf("GetClient: %v, %+v", err, gotClient)
	}
	if err := st.DeleteClient(ctx, "c1"); err != nil {
		t.Fatalf("DeleteClient: %v", err)
	}
	if _, err := st.GetClient(ctx, "c1"); !errors.Is(err, goauth2.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}

	// Single-use AuthCode.
	now := time.Now()
	ac := &goauth2.AuthCode{
		Code:      "code-123",
		ClientID:  "c1",
		UserID:    "u1",
		ExpiresAt: now.Add(time.Minute),
		CreatedAt: now,
	}
	if err := st.SaveAuthCode(ctx, ac); err != nil {
		t.Fatalf("SaveAuthCode: %v", err)
	}
	consumed, err := st.ConsumeAuthCode(ctx, "code-123")
	if err != nil || consumed.UserID != "u1" {
		t.Fatalf("ConsumeAuthCode: %v, %+v", err, consumed)
	}
	if _, err := st.ConsumeAuthCode(ctx, "code-123"); !errors.Is(err, goauth2.ErrNotFound) {
		t.Fatalf("expected second ConsumeAuthCode to return ErrNotFound, got %v", err)
	}

	// Token save, lookup, and revocation.
	tok := &goauth2.Token{
		AccessToken:      "acc-1",
		RefreshToken:     "ref-1",
		TokenType:        "Bearer",
		ClientID:         "c1",
		UserID:           "u1",
		Scopes:           []string{"read"},
		AccessExpiresAt:  now.Add(time.Hour),
		RefreshExpiresAt: now.Add(24 * time.Hour),
		CreatedAt:        now,
	}
	if err := st.SaveToken(ctx, tok); err != nil {
		t.Fatalf("SaveToken: %v", err)
	}
	if _, err := st.GetByAccessToken(ctx, "acc-1"); err != nil {
		t.Fatalf("GetByAccessToken: %v", err)
	}
	if _, err := st.GetByRefreshToken(ctx, "ref-1"); err != nil {
		t.Fatalf("GetByRefreshToken: %v", err)
	}
	_ = st.RevokeAccessToken(ctx, "acc-1")
	_ = st.RevokeRefreshToken(ctx, "ref-1")
	if _, err := st.GetByAccessToken(ctx, "acc-1"); !errors.Is(err, goauth2.ErrNotFound) {
		t.Fatalf("expected revoked access token ErrNotFound, got %v", err)
	}
	if _, err := st.GetByRefreshToken(ctx, "ref-1"); !errors.Is(err, goauth2.ErrNotFound) {
		t.Fatalf("expected revoked refresh token ErrNotFound, got %v", err)
	}
}
