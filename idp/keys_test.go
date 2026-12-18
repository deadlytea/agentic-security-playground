package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
)

func TestLoadSigningKeyPersistsAndReloads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "signing-key.json")
	first, err := loadSigningKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if first.Algorithm != "ES384" || first.Use != "sig" || first.KeyID == "" {
		t.Fatalf("unexpected key metadata: alg=%q use=%q kid=%q", first.Algorithm, first.Use, first.KeyID)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("key file mode = %o, want 600", mode)
	}

	second, err := loadSigningKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if second.KeyID != first.KeyID {
		t.Fatalf("key was regenerated: %q -> %q", first.KeyID, second.KeyID)
	}
	if !first.Key.(*ecdsa.PrivateKey).Equal(second.Key) {
		t.Fatal("reloaded key differs")
	}
}

func TestLoadSigningKeyReadsNodeFormat(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d, err := priv.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	// Field order and content as written by jose's exportJWK plus the Node IdP's kid/alg/use.
	nodeJSON := `{"kty":"EC","x":"` + b64(pub[1:49]) + `","y":"` + b64(pub[49:]) + `","crv":"P-384","d":"` + b64(d) +
		`","kid":"0b5c1f4e-2f1a-4c39-9a57-1e0c7c3f9d21","alg":"ES384","use":"sig"}`
	path := filepath.Join(t.TempDir(), "signing-key.json")
	if err := os.WriteFile(path, []byte(nodeJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := loadSigningKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.KeyID != "0b5c1f4e-2f1a-4c39-9a57-1e0c7c3f9d21" || !priv.Equal(got.Key) {
		t.Fatalf("Node-written key was not reused (kid %q)", got.KeyID)
	}
}

func TestLoadSigningKeyRegenerates(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rs256, err := json.Marshal(jose.JSONWebKey{Key: rsaKey, KeyID: "old-rsa", Algorithm: "RS256", Use: "sig"})
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongCurve, err := json.Marshal(jose.JSONWebKey{Key: p256, KeyID: "p256", Algorithm: "ES384", Use: "sig"})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		contents []byte
	}{
		{"previous RS256 key", rs256},
		{"ES384 label on a P-256 key", wrongCurve},
		{"not JSON", []byte("not json")},
		{"empty file", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "signing-key.json")
			if err := os.WriteFile(path, tt.contents, 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := loadSigningKey(path)
			if err != nil {
				t.Fatal(err)
			}
			if got.Algorithm != "ES384" || got.KeyID == "old-rsa" || got.KeyID == "p256" {
				t.Fatalf("key not regenerated: alg=%q kid=%q", got.Algorithm, got.KeyID)
			}
			reloaded, err := loadSigningKey(path)
			if err != nil {
				t.Fatal(err)
			}
			if reloaded.KeyID != got.KeyID {
				t.Fatal("regenerated key was not written back")
			}
		})
	}
}

func TestLoadSigningKeyUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read any file")
	}
	path := filepath.Join(t.TempDir(), "signing-key.json")
	if err := os.WriteFile(path, []byte("{}"), 0o000); err != nil {
		t.Fatal(err)
	}
	_, err := loadSigningKey(path)
	if err == nil || !strings.Contains(err.Error(), "docker compose down -v") {
		t.Fatalf("want a stale-volume hint, got %v", err)
	}
}
