// Package cred provides AES-256-GCM encryption for endpoint credentials at
// rest. The 32-byte key comes exclusively from the SENTINEL_CRED_KEY app
// secret (declared in moses-app.config.json `secrets.external[]`, generated
// by the platform, injected as an env var) — it is NEVER hardcoded.
//
// Lane B uses this to seal a private endpoint's Keycloak password before
// writing endpoint_credentials.secret_ciphertext / secret_nonce, and to open
// it again when minting a token. The foundation ticket only needs the helper
// present and key-validated at startup.
package cred

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// EnvKey is the env var that carries the 32-byte encryption key.
const EnvKey = "SENTINEL_CRED_KEY"

// ErrKeyMissing is returned when SENTINEL_CRED_KEY is unset/blank.
var ErrKeyMissing = errors.New(EnvKey + " is not set")

// Cipher seals and opens credential secrets with AES-256-GCM. It is
// safe for concurrent use (the underlying cipher.AEAD is stateless once
// constructed).
type Cipher struct {
	aead cipher.AEAD
}

// NewCipherFromEnv builds a Cipher from SENTINEL_CRED_KEY. The value may be
// 64 hex chars, base64 of 32 bytes, or 32 raw bytes — all decode to a
// 256-bit key. The platform `generate: {type: hex, bytes: 32}` declaration
// produces the hex form.
func NewCipherFromEnv() (*Cipher, error) {
	raw := strings.TrimSpace(os.Getenv(EnvKey))
	if raw == "" {
		return nil, ErrKeyMissing
	}
	key, err := decodeKey(raw)
	if err != nil {
		return nil, err
	}
	return NewCipher(key)
}

// NewCipher builds a Cipher from a 32-byte key.
func NewCipher(key []byte) (*Cipher, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("%s must be 32 bytes, got %d", EnvKey, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}
	return &Cipher{aead: aead}, nil
}

// Encrypt seals plaintext, returning the ciphertext and the random nonce
// used. Persist BOTH (secret_ciphertext, secret_nonce). A fresh nonce is
// generated on every call.
func (c *Cipher) Encrypt(plaintext []byte) (ciphertext, nonce []byte, err error) {
	nonce = make([]byte, c.aead.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, fmt.Errorf("read nonce: %w", err)
	}
	ciphertext = c.aead.Seal(nil, nonce, plaintext, nil)
	return ciphertext, nonce, nil
}

// Decrypt opens a (ciphertext, nonce) pair produced by Encrypt. It returns
// an error if the nonce size is wrong or the data fails authentication.
func (c *Cipher) Decrypt(ciphertext, nonce []byte) ([]byte, error) {
	if len(nonce) != c.aead.NonceSize() {
		return nil, fmt.Errorf("invalid nonce size %d (want %d)", len(nonce), c.aead.NonceSize())
	}
	plaintext, err := c.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}
	return plaintext, nil
}

// decodeKey accepts hex, base64, or raw 32-byte forms.
func decodeKey(raw string) ([]byte, error) {
	if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil && len(b) == 32 {
		return b, nil
	}
	if len(raw) == 32 {
		return []byte(raw), nil
	}
	return nil, fmt.Errorf("%s must decode to 32 bytes (hex/base64/raw); got a %d-char value", EnvKey, len(raw))
}
