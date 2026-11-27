package redis_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"testing"
	"time"

	"github.com/johanastborg/GoAuth2"
	redisstore "github.com/johanastborg/GoAuth2/store/redis"
)

func startEphemeralRedis(t *testing.T) string {
	t.Helper()

	redisBin, err := exec.LookPath("redis-server")
	if err != nil {
		t.Skip("redis-server binary not found on PATH; skipping Redis integration test")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate ephemeral port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	dir := t.TempDir()
	cmd := exec.Command(
		redisBin,
		"--bind", "127.0.0.1",
		"--port", fmt.Sprintf("%d", port),
		"--dir", dir,
		"--save", "",
		"--appendonly", "no",
		"--loglevel", "warning",
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start redis-server: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	st := redisstore.NewFromAddr(addr, "", 0)
	defer st.Close()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if err := st.Ping(context.Background()); err == nil {
			return addr
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for ephemeral redis-server on %s", addr)
	return ""
}

func TestRedisStoreLifecycleAndTTL(t *testing.T) {
	addr := startEphemeralRedis(t)
	ctx := context.Background()

	st := redisstore.NewFromAddr(addr, "", 0, redisstore.WithKeyPrefix("test_oauth:"))
	defer st.Close()

	// 1. Client CRUD.
	client := &goauth2.Client{
		ID:            "redis-client",
		Secret:        "redis-secret",
		RedirectURIs:  []string{"http://localhost:8080/callback"},
		AllowedGrants: []goauth2.GrantType{goauth2.GrantAuthorizationCode, goauth2.GrantClientCredentials},
		AllowedScopes: []string{"read", "write"},
	}
	if err := st.SaveClient(ctx, client); err != nil {
		t.Fatalf("SaveClient: %v", err)
	}
	gotClient, err := st.GetClient(ctx, "redis-client")
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	if gotClient.Secret != "redis-secret" || len(gotClient.AllowedScopes) != 2 {
		t.Fatalf("unexpected client: %+v", gotClient)
	}

	// 2. Atomic single-use AuthCode via GETDEL.
	now := time.Now()
	ac := &goauth2.AuthCode{
		Code:                "redis-code-xyz",
		ClientID:            "redis-client",
		UserID:              "user-99",
		RedirectURI:         "http://localhost:8080/callback",
		Scopes:              []string{"read"},
		CodeChallenge:       "challenge",
		CodeChallengeMethod: goauth2.CodeChallengeS256,
		ExpiresAt:           now.Add(30 * time.Second),
		CreatedAt:           now,
	}
	if err := st.SaveAuthCode(ctx, ac); err != nil {
		t.Fatalf("SaveAuthCode: %v", err)
	}
	consumed, err := st.ConsumeAuthCode(ctx, "redis-code-xyz")
	if err != nil {
		t.Fatalf("ConsumeAuthCode: %v", err)
	}
	if consumed.UserID != "user-99" {
		t.Fatalf("unexpected AuthCode user: %+v", consumed)
	}
	if _, err := st.ConsumeAuthCode(ctx, "redis-code-xyz"); !errors.Is(err, goauth2.ErrNotFound) {
		t.Fatalf("expected second ConsumeAuthCode to fail with ErrNotFound, got %v", err)
	}

	// 3. Token storage, native Redis TTL expiration, and explicit revocation.
	shortToken := &goauth2.Token{
		AccessToken:     "short-lived-access",
		TokenType:       "Bearer",
		ClientID:        "redis-client",
		Scopes:          []string{"read"},
		AccessExpiresAt: time.Now().Add(150 * time.Millisecond),
		CreatedAt:       time.Now(),
	}
	if err := st.SaveToken(ctx, shortToken); err != nil {
		t.Fatalf("SaveToken short: %v", err)
	}
	if _, err := st.GetByAccessToken(ctx, "short-lived-access"); err != nil {
		t.Fatalf("expected active short token: %v", err)
	}
	time.Sleep(250 * time.Millisecond)
	if _, err := st.GetByAccessToken(ctx, "short-lived-access"); !errors.Is(err, goauth2.ErrNotFound) {
		t.Fatalf("expected Redis TTL to expire short-lived-access, got %v", err)
	}

	tok := &goauth2.Token{
		AccessToken:      "acc-redis-1",
		RefreshToken:     "ref-redis-1",
		TokenType:        "Bearer",
		ClientID:         "redis-client",
		UserID:           "user-99",
		Scopes:           []string{"read", "write"},
		AccessExpiresAt:  time.Now().Add(time.Minute),
		RefreshExpiresAt: time.Now().Add(time.Hour),
		CreatedAt:        time.Now(),
	}
	if err := st.SaveToken(ctx, tok); err != nil {
		t.Fatalf("SaveToken: %v", err)
	}
	if _, err := st.GetByRefreshToken(ctx, "ref-redis-1"); err != nil {
		t.Fatalf("GetByRefreshToken: %v", err)
	}
	if err := st.RevokeAccessToken(ctx, "acc-redis-1"); err != nil {
		t.Fatalf("RevokeAccessToken: %v", err)
	}
	if err := st.RevokeRefreshToken(ctx, "ref-redis-1"); err != nil {
		t.Fatalf("RevokeRefreshToken: %v", err)
	}
	if _, err := st.GetByAccessToken(ctx, "acc-redis-1"); !errors.Is(err, goauth2.ErrNotFound) {
		t.Fatalf("expected revoked access token ErrNotFound, got %v", err)
	}

	if err := st.DeleteClient(ctx, "redis-client"); err != nil {
		t.Fatalf("DeleteClient: %v", err)
	}
	if _, err := st.GetClient(ctx, "redis-client"); !errors.Is(err, goauth2.ErrNotFound) {
		t.Fatalf("expected deleted client ErrNotFound, got %v", err)
	}
}
