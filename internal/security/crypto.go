// Package security holds the two things that keep untrusted input from becoming a
// compromise: envelope encryption of endpoint signing secrets at rest, and the
// SSRF-resistant HTTP transport used to reach untrusted destination URLs.
package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
)

// ErrCiphertextTooShort indicates a truncated or corrupt stored secret.
var ErrCiphertextTooShort = errors.New("ciphertext shorter than nonce")

// Cipher encrypts endpoint signing secrets with AES-256-GCM under a master key
// supplied via HOOKRELAY_MASTER_KEY.
//
// GCM is authenticated, so a tampered ciphertext fails to open rather than
// decrypting to attacker-chosen bytes. The nonce is random per encryption and
// prefixed to the ciphertext; with 96-bit random nonces the birthday bound is far
// beyond any plausible number of endpoints.
type Cipher struct {
	aead cipher.AEAD
}

// NewCipher builds a Cipher from a 32-byte key.
func NewCipher(masterKey []byte) (*Cipher, error) {
	if len(masterKey) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes, got %d", len(masterKey))
	}
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, fmt.Errorf("new aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}
	return &Cipher{aead: aead}, nil
}

// Encrypt returns nonce||ciphertext||tag.
func (c *Cipher) Encrypt(plaintext []byte) ([]byte, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("read nonce: %w", err)
	}
	return c.aead.Seal(nonce, nonce, plaintext, nil), nil
}

// Decrypt reverses Encrypt. It returns an error for any tampered ciphertext.
func (c *Cipher) Decrypt(blob []byte) ([]byte, error) {
	n := c.aead.NonceSize()
	if len(blob) < n {
		return nil, ErrCiphertextTooShort
	}
	plaintext, err := c.aead.Open(nil, blob[:n], blob[n:], nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt signing secret: %w", err)
	}
	return plaintext, nil
}

// GenerateSigningSecret returns a fresh 32-byte secret, base64url-encoded so it can
// be shown to a human and pasted into a receiver's configuration.
func GenerateSigningSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("generate signing secret: %w", err)
	}
	return "whsec_" + base64.RawURLEncoding.EncodeToString(buf), nil
}
