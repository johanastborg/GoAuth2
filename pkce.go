package goauth2

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
)

// TokenGenerator generates opaque authorization codes, access tokens, and refresh tokens.
type TokenGenerator interface {
	GenerateAuthCode(ctx context.Context) (string, error)
	GenerateAccessToken(ctx context.Context) (string, error)
	GenerateRefreshToken(ctx context.Context) (string, error)
}

// RandomTokenGenerator generates cryptographically secure URL-safe tokens using crypto/rand.
type RandomTokenGenerator struct {
	ByteLength int
}

// NewRandomTokenGenerator returns a RandomTokenGenerator with 32 bytes (256 bits) of entropy.
func NewRandomTokenGenerator() *RandomTokenGenerator {
	return &RandomTokenGenerator{ByteLength: 32}
}

func (g *RandomTokenGenerator) generate() (string, error) {
	n := g.ByteLength
	if n <= 0 {
		n = 32
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("goauth2: failed to read random bytes: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (g *RandomTokenGenerator) GenerateAuthCode(_ context.Context) (string, error) {
	return g.generate()
}

func (g *RandomTokenGenerator) GenerateAccessToken(_ context.Context) (string, error) {
	return g.generate()
}

func (g *RandomTokenGenerator) GenerateRefreshToken(_ context.Context) (string, error) {
	return g.generate()
}

// GenerateCodeChallengeS256 computes the RFC 7636 S256 PKCE code_challenge for a code_verifier.
func GenerateCodeChallengeS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// IsValidCodeVerifier validates RFC 7636 Section 4.1 code_verifier length (43..128)
// and unreserved character set ([A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~").
func IsValidCodeVerifier(verifier string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	for i := 0; i < len(verifier); i++ {
		c := verifier[i]
		isAlphaNum := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		isUnreserved := c == '-' || c == '.' || c == '_' || c == '~'
		if !isAlphaNum && !isUnreserved {
			return false
		}
	}
	return true
}

// VerifyPKCE verifies a PKCE code_verifier against the stored challenge and method (RFC 7636).
func VerifyPKCE(method CodeChallengeMethod, challenge, verifier string) bool {
	if challenge == "" || !IsValidCodeVerifier(verifier) {
		return false
	}
	switch method {
	case CodeChallengeS256:
		computed := GenerateCodeChallengeS256(verifier)
		return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
	case CodeChallengePlain, "":
		return subtle.ConstantTimeCompare([]byte(verifier), []byte(challenge)) == 1
	default:
		return false
	}
}
