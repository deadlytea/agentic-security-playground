package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"uuid"

	"github.com/go-jose/go-jose/v4"
)

const signingAlg = jose.ES384

const staleVolumeHint = "if the /keys volume was created by an older image, recreate it with `docker compose down -v`"

// loadSigningKey returns the persisted ES384 private JWK at path, generating and saving a new one
// when the file is missing, unparseable, or holds a key for another algorithm (e.g. a former RS256 key).
func loadSigningKey(path string) (jose.JSONWebKey, error) {
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		var jwk jose.JSONWebKey
		if json.Unmarshal(data, &jwk) == nil && usable(jwk) {
			return jwk, nil
		}
	case !errors.Is(err, fs.ErrNotExist):
		return jose.JSONWebKey{}, fmt.Errorf("read signing key: %w (%s)", err, staleVolumeHint)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return jose.JSONWebKey{}, fmt.Errorf("generate signing key: %w", err)
	}
	jwk := jose.JSONWebKey{Key: priv, KeyID: uuid.NewV4().String(), Algorithm: string(signingAlg), Use: "sig"}
	if err := saveKey(path, jwk); err != nil {
		return jose.JSONWebKey{}, fmt.Errorf("save signing key: %w (%s)", err, staleVolumeHint)
	}
	return jwk, nil
}

func usable(jwk jose.JSONWebKey) bool {
	priv, ok := jwk.Key.(*ecdsa.PrivateKey)
	return ok && jwk.Algorithm == string(signingAlg) && jwk.KeyID != "" && priv.Curve == elliptic.P384()
}

// saveKey writes via a temp file and rename so a crash never leaves a truncated key behind.
func saveKey(path string, jwk jose.JSONWebKey) error {
	data, err := json.Marshal(jwk)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".signing-key-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
