// Package auth issues and verifies HookRelay API keys. Keys contain 256 bits of
// random secret material; only a SHA-256 digest is stored.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/Mehul72/hookrelay/internal/events"
)

// KeyPrefix marks a HookRelay API key in logs and secret scanners.
const KeyPrefix = "hr"

// Errors surfaced by the authentication middleware.
var (
	ErrNoCredentials = errors.New("missing API key")
	ErrMalformedKey  = errors.New("malformed API key")
	ErrUnknownKey    = errors.New("unknown API key")
)

// GeneratedKey contains the one-time plaintext and its stored representation.
type GeneratedKey struct {
	// Plaintext is shown to the operator exactly once.
	Plaintext string
	// Hash is what gets stored.
	Hash []byte
	// Prefix identifies the key without exposing its secret portion.
	Prefix string
}

// GenerateAPIKey mints a new key.
func GenerateAPIKey() (*GeneratedKey, error) {
	idBytes := make([]byte, 15)
	secretBytes := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, idBytes); err != nil {
		return nil, fmt.Errorf("generate key id: %w", err)
	}
	if _, err := io.ReadFull(rand.Reader, secretBytes); err != nil {
		return nil, fmt.Errorf("generate key secret: %w", err)
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	prefix := strings.ToLower(enc.EncodeToString(idBytes))
	plaintext := KeyPrefix + "_" + prefix + "_" + strings.ToLower(enc.EncodeToString(secretBytes))
	return &GeneratedKey{
		Plaintext: plaintext,
		Hash:      HashKey(plaintext),
		Prefix:    prefix,
	}, nil
}

// HashKey returns the stored representation of a plaintext key.
func HashKey(plaintext string) []byte {
	sum := sha256.Sum256([]byte(plaintext))
	return sum[:]
}

// ExtractKey pulls the plaintext key out of an Authorization header value.
// Both "Bearer <key>" and a bare key are accepted.
func ExtractKey(authorization string) (string, error) {
	v := strings.TrimSpace(authorization)
	if v == "" {
		return "", ErrNoCredentials
	}
	if scheme, rest, ok := strings.Cut(v, " "); ok {
		if !strings.EqualFold(scheme, "bearer") {
			return "", ErrMalformedKey
		}
		v = strings.TrimSpace(rest)
	}
	if !strings.HasPrefix(v, KeyPrefix+"_") || strings.Count(v, "_") != 2 {
		return "", ErrMalformedKey
	}
	return v, nil
}

// TenantLookup is the store dependency of Authenticator, kept as an interface so
// unit tests need no database.
type TenantLookup interface {
	TenantByAPIKeyHash(ctx context.Context, hash []byte) (*events.Tenant, error)
}

// Authenticator resolves an Authorization header to a tenant.
type Authenticator struct {
	lookup TenantLookup
}

// NewAuthenticator builds an Authenticator over a tenant store.
func NewAuthenticator(l TenantLookup) *Authenticator { return &Authenticator{lookup: l} }

// Authenticate validates the header and returns the owning tenant. Callers should
// expose the same response for every authentication failure.
func (a *Authenticator) Authenticate(ctx context.Context, authorization string) (*events.Tenant, error) {
	key, err := ExtractKey(authorization)
	if err != nil {
		return nil, err
	}
	hash := HashKey(key)
	tenant, err := a.lookup.TenantByAPIKeyHash(ctx, hash)
	if err != nil {
		return nil, ErrUnknownKey
	}
	return tenant, nil
}

// ConstantTimeEqual compares two secrets without leaking their common prefix length.
func ConstantTimeEqual(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}
