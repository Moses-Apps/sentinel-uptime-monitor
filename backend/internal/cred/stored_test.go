package cred

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func testCipher(t *testing.T) *Cipher {
	t.Helper()
	c, err := NewCipher(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSealString_RoundTripRandomNonceTamperAndSeparation(t *testing.T) {
	c := testCipher(t)
	a, err := c.SealString("key-123456")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := c.SealString("key-123456")
	if !IsSealed(a) || strings.Contains(a, "key-123456") || a == b {
		t.Fatalf("sealed=%q (must be marked, opaque, and differ per call: %q)", a, b)
	}
	if got, err := c.OpenString(a); err != nil || got != "key-123456" {
		t.Fatalf("open = %q, %v", got, err)
	}
	if _, err := c.OpenString(a[:len(a)-3] + "AAA"); err == nil {
		t.Fatal("tampered value must not open")
	}
	// A credential-vault ciphertext (no AAD) must not open as a stored secret.
	ct, nonce, _ := c.Encrypt([]byte("pw"))
	if _, err := c.OpenString(sealedPrefix + b64(append(append([]byte{}, nonce...), ct...))); err == nil {
		t.Fatal("domain separation: vault ciphertext opened as a stored secret")
	}
	// Legacy plaintext passes through OpenString unchanged.
	if got, err := c.OpenString("plain"); err != nil || got != "plain" {
		t.Fatalf("legacy plaintext: %q %v", got, err)
	}
}

func TestSealMap_NeverSilentlyPlaintext(t *testing.T) {
	c := testCipher(t)
	got, err := SealMap(c, map[string]string{"X-Api-Key": "k", "X-Old": mustSeal(t, c, "old")})
	if err != nil || !IsSealed(got["X-Api-Key"]) || !IsSealed(got["X-Old"]) {
		t.Fatalf("%v %v", got, err)
	}
	back, err := OpenMap(c, got)
	if err != nil || back["X-Api-Key"] != "k" || back["X-Old"] != "old" {
		t.Fatalf("%v %v", back, err)
	}
	if _, err := SealMap(nil, map[string]string{"X-Api-Key": "k"}); !errors.Is(err, ErrNoKey) {
		t.Fatalf("no key must refuse to store: %v", err)
	}
	if got, err := SealMap(nil, map[string]string{}); err != nil || len(got) != 0 {
		t.Fatalf("an empty map needs no key: %v %v", got, err)
	}
	if _, err := OpenMap(nil, map[string]string{"X": mustSeal(t, c, "v")}); !errors.Is(err, ErrNoKey) {
		t.Fatalf("sealed value without a key: %v", err)
	}
	if got, err := OpenMap(nil, map[string]string{"X": "legacy"}); err != nil || got["X"] != "legacy" {
		t.Fatalf("legacy plaintext without key: %v %v", got, err)
	}
}

func TestSealTarget_SealsURLsAndHeadersKeepsTheRest(t *testing.T) {
	c := testCipher(t)
	raw := []byte(`{"url":"https://hooks.example.com/T/B/TOKEN","provider_url":"https://mail.example.com/send?k=1","address":"a@b.c","headers":{"X-Token":"hdr"}}`)
	sealed, changed, err := SealTarget(c, raw)
	if err != nil || !changed {
		t.Fatalf("%v changed=%v", err, changed)
	}
	for _, leak := range []string{"TOKEN", "k=1", "hdr", "hooks.example.com"} {
		if strings.Contains(string(sealed), leak) {
			t.Fatalf("sealed target leaks %q: %s", leak, sealed)
		}
	}
	if !strings.Contains(string(sealed), "a@b.c") {
		t.Fatal("recipient stays readable")
	}
	again, changed, err := SealTarget(c, sealed)
	if err != nil || changed || string(again) != string(sealed) {
		t.Fatalf("sealing is idempotent: changed=%v err=%v", changed, err)
	}
	opened, err := OpenTarget(c, sealed)
	var a, b map[string]any
	_ = json.Unmarshal(opened, &a)
	_ = json.Unmarshal(raw, &b)
	if err != nil || a["url"] != b["url"] || a["headers"].(map[string]any)["X-Token"] != "hdr" {
		t.Fatalf("round trip: %s %v", opened, err)
	}
	if _, _, err := SealTarget(nil, raw); !errors.Is(err, ErrNoKey) {
		t.Fatalf("no key: %v", err)
	}
	if out, ch, err := SealTarget(nil, []byte(`{"address":"a@b.c"}`)); err != nil || ch || string(out) != `{"address":"a@b.c"}` {
		t.Fatalf("a target without secrets needs no key: %s %v %v", out, ch, err)
	}
}

func mustSeal(t *testing.T, c *Cipher, s string) string {
	t.Helper()
	v, err := c.SealString(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
