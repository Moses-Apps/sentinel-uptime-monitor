package cred

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"io"
	"testing"
)

func newTestKeyHex(t *testing.T) string {
	t.Helper()
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		t.Fatalf("rand key: %v", err)
	}
	return hex.EncodeToString(key)
}

func TestNewCipherFromEnv_RoundTrip(t *testing.T) {
	t.Setenv(EnvKey, newTestKeyHex(t))

	c, err := NewCipherFromEnv()
	if err != nil {
		t.Fatalf("NewCipherFromEnv: %v", err)
	}

	plain := []byte("hunter2-keycloak-password")
	ct, nonce, err := c.Encrypt(plain)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Equal(ct, plain) {
		t.Fatal("ciphertext must not equal plaintext")
	}

	got, err := c.Decrypt(ct, nonce)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("round trip mismatch: got %q want %q", got, plain)
	}
}

func TestEncrypt_UniqueNonces(t *testing.T) {
	c, err := NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	_, n1, _ := c.Encrypt([]byte("a"))
	_, n2, _ := c.Encrypt([]byte("a"))
	if bytes.Equal(n1, n2) {
		t.Fatal("expected a fresh nonce per Encrypt call")
	}
}

func TestDecrypt_TamperedFails(t *testing.T) {
	c, _ := NewCipher(make([]byte, 32))
	ct, nonce, _ := c.Encrypt([]byte("secret"))
	ct[0] ^= 0xFF // flip a bit
	if _, err := c.Decrypt(ct, nonce); err == nil {
		t.Fatal("expected authentication failure on tampered ciphertext")
	}
}

func TestDecrypt_WrongKeyFails(t *testing.T) {
	a, _ := NewCipher(bytes.Repeat([]byte{1}, 32))
	b, _ := NewCipher(bytes.Repeat([]byte{2}, 32))
	ct, nonce, _ := a.Encrypt([]byte("secret"))
	if _, err := b.Decrypt(ct, nonce); err == nil {
		t.Fatal("expected decryption with the wrong key to fail")
	}
}

func TestNewCipherFromEnv_Missing(t *testing.T) {
	t.Setenv(EnvKey, "")
	if _, err := NewCipherFromEnv(); err != ErrKeyMissing {
		t.Fatalf("got %v, want ErrKeyMissing", err)
	}
}

func TestDecodeKey_Forms(t *testing.T) {
	raw := bytes.Repeat([]byte{7}, 32)

	if _, err := decodeKey(hex.EncodeToString(raw)); err != nil {
		t.Fatalf("hex form: %v", err)
	}
	if _, err := decodeKey(string(raw)); err != nil {
		t.Fatalf("raw 32-byte form: %v", err)
	}
	if _, err := decodeKey("too-short"); err == nil {
		t.Fatal("expected error for an undersized key")
	}
}
