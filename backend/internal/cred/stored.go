package cred

// Encryption at rest for the secrets a monitor or notification design stores:
// request-header values, webhook URLs (tokens live in their path/query) and
// email-provider URLs. They use the same SENTINEL_CRED_KEY as the credential
// vault; domain separation comes from the GCM additional data, so a vault
// ciphertext can never be replayed as a stored secret or the other way round.
//
// A sealed value is "enc:v1:" + base64(nonce || ciphertext) with a fresh random
// nonce per value. Plaintext values written before encryption existed are still
// readable (legacy) and are rewritten by MigrateStoredSecrets at startup. With
// no key the app refuses to STORE a new secret (ErrNoKey): never plaintext.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"
)

const sealedPrefix = "enc:v1:"

// storedAAD separates stored secrets from the credential vault's ciphertexts.
var storedAAD = []byte("sentinel/stored-secret/v1")

// ErrNoKey means a secret must be sealed or opened but no key is configured.
var ErrNoKey = errors.New("stored-secret encryption key unavailable")

// IsSealed reports whether s is a sealed value.
func IsSealed(s string) bool { return strings.HasPrefix(s, sealedPrefix) }

// SealString encrypts s with a fresh random nonce.
func (c *Cipher) SealString(s string) (string, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("read nonce: %w", err)
	}
	ct := c.aead.Seal(nonce, nonce, []byte(s), storedAAD) // nonce || ciphertext
	return sealedPrefix + base64.StdEncoding.EncodeToString(ct), nil
}

// OpenString decrypts a sealed value; a legacy plaintext value is returned as is.
func (c *Cipher) OpenString(s string) (string, error) {
	if !IsSealed(s) {
		return s, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, sealedPrefix))
	if err != nil || len(raw) < c.aead.NonceSize() {
		return "", errors.New("stored secret is malformed")
	}
	n := c.aead.NonceSize()
	pt, err := c.aead.Open(nil, raw[:n], raw[n:], storedAAD)
	if err != nil {
		return "", errors.New("stored secret could not be decrypted")
	}
	return string(pt), nil
}

// SealMap seals every plaintext value of a header map. Already sealed values
// are kept. A non-empty map needs a key.
func SealMap(c *Cipher, m map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(m))
	for k, v := range m {
		if IsSealed(v) {
			out[k] = v
			continue
		}
		if c == nil {
			return nil, ErrNoKey
		}
		s, err := c.SealString(v)
		if err != nil {
			return nil, err
		}
		out[k] = s
	}
	return out, nil
}

// OpenMap opens every sealed value of a header map (legacy plaintext is kept).
func OpenMap(c *Cipher, m map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(m))
	for k, v := range m {
		if !IsSealed(v) {
			out[k] = v
			continue
		}
		if c == nil {
			return nil, ErrNoKey
		}
		o, err := c.OpenString(v)
		if err != nil {
			return nil, err
		}
		out[k] = o
	}
	return out, nil
}

var targetURLKeys = []string{"url", "provider_url"}

func asHeaderMap(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, x := range m {
		if s, ok := x.(string); ok {
			out[k] = s
		}
	}
	return out
}

// SealTarget seals the secret parts of a notification design target (url,
// provider_url, header values). The bool reports whether anything changed.
func SealTarget(c *Cipher, raw []byte) ([]byte, bool, error) {
	return transformTarget(raw, func(s string) (string, error) {
		if IsSealed(s) {
			return s, nil
		}
		if c == nil {
			return "", ErrNoKey
		}
		return c.SealString(s)
	})
}

// OpenTarget is the inverse of SealTarget (legacy plaintext is kept).
func OpenTarget(c *Cipher, raw []byte) ([]byte, error) {
	out, _, err := transformTarget(raw, func(s string) (string, error) {
		if !IsSealed(s) {
			return s, nil
		}
		if c == nil {
			return "", ErrNoKey
		}
		return c.OpenString(s)
	})
	return out, err
}

func transformTarget(raw []byte, f func(string) (string, error)) ([]byte, bool, error) {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return raw, false, nil
	}
	changed := false
	apply := func(s string) (string, error) {
		o, err := f(s)
		if err == nil && o != s {
			changed = true
		}
		return o, err
	}
	for _, k := range targetURLKeys {
		if s, ok := m[k].(string); ok && s != "" {
			o, err := apply(s)
			if err != nil {
				return nil, false, err
			}
			m[k] = o
		}
	}
	if h := asHeaderMap(m["headers"]); h != nil {
		for k, v := range h {
			o, err := apply(v)
			if err != nil {
				return nil, false, err
			}
			h[k] = o
		}
		m["headers"] = h
	}
	if !changed {
		return raw, false, nil
	}
	out, err := json.Marshal(m)
	return out, true, err
}

// MigrateStoredSecrets seals plaintext request headers and notification
// targets written by earlier versions. Idempotent: sealed values are skipped,
// so a second run changes nothing. Without a key nothing is touched.
func MigrateStoredSecrets(ctx context.Context, db *sql.DB, c *Cipher) error {
	if c == nil {
		return nil
	}
	type row struct{ id, val string }
	load := func(q string) ([]row, error) {
		rs, err := db.QueryContext(ctx, q)
		if err != nil {
			return nil, err
		}
		defer rs.Close()
		var out []row
		for rs.Next() {
			var r row
			if err := rs.Scan(&r.id, &r.val); err != nil {
				return nil, err
			}
			out = append(out, r)
		}
		return out, rs.Err()
	}
	n := 0
	eps, err := load(`SELECT id::text, request_headers::text FROM endpoints WHERE request_headers <> '{}'::jsonb`)
	if err != nil {
		return err
	}
	for _, r := range eps {
		var h map[string]string
		if json.Unmarshal([]byte(r.val), &h) != nil {
			continue
		}
		plain := false
		for _, v := range h {
			if !IsSealed(v) {
				plain = true
			}
		}
		if !plain {
			continue
		}
		sealed, err := SealMap(c, h)
		if err != nil {
			return err
		}
		b, _ := json.Marshal(sealed)
		if _, err := db.ExecContext(ctx, `UPDATE endpoints SET request_headers = $2::jsonb WHERE id = $1`, r.id, string(b)); err != nil {
			return err
		}
		n++
	}
	ds, err := load(`SELECT id::text, target::text FROM notification_designs WHERE target <> '{}'::jsonb`)
	if err != nil {
		return err
	}
	for _, r := range ds {
		sealed, changed, err := SealTarget(c, []byte(r.val))
		if err != nil {
			return err
		}
		if !changed {
			continue
		}
		if _, err := db.ExecContext(ctx, `UPDATE notification_designs SET target = $2::jsonb WHERE id = $1`, r.id, string(sealed)); err != nil {
			return err
		}
		n++
	}
	if n > 0 {
		log.Printf("cred: sealed %d plaintext secret row(s) at rest", n)
	}
	return nil
}
