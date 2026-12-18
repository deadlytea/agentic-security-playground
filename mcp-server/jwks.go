package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	jwksFetchTimeout = 5 * time.Second
	jwksMinRefresh   = 5 * time.Second
	jwksMaxBytes     = 1 << 20
)

var errKeysUnavailable = errors.New("signing keys unavailable")

// keySet caches the IdP's public signing keys. It fetches lazily, so the server starts while
// the IdP is still coming up, and refetches on an unknown kid at most once per minRefresh.
type keySet struct {
	url        string
	client     *http.Client
	minRefresh time.Duration

	// fetchMu serialises refetches and guards lastFetch and fetchErr; mu guards only keys, so
	// lookups of cached kids never wait on the network.
	fetchMu   sync.Mutex
	lastFetch time.Time
	fetchErr  error

	mu   sync.RWMutex
	keys map[string]jose.JSONWebKey
}

func newKeySet(url string, client *http.Client) *keySet {
	return &keySet{url: url, client: client, minRefresh: jwksMinRefresh}
}

func (k *keySet) get(ctx context.Context, kid string) (jose.JSONWebKey, error) {
	if kid == "" {
		return jose.JSONWebKey{}, errors.New("token header has no kid")
	}
	if key, ok := k.lookup(kid); ok {
		return key, nil
	}

	k.fetchMu.Lock()
	defer k.fetchMu.Unlock()
	if key, ok := k.lookup(kid); ok {
		return key, nil
	}
	if k.lastFetch.IsZero() || time.Since(k.lastFetch) >= k.minRefresh {
		k.lastFetch = time.Now()
		// Detached from the request so one client hanging up cannot fail the refresh for others.
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), jwksFetchTimeout)
		defer cancel()
		keys, err := k.fetch(fetchCtx)
		k.fetchErr = err
		if err == nil {
			k.mu.Lock()
			k.keys = keys
			k.mu.Unlock()
		}
	}
	if key, ok := k.lookup(kid); ok {
		return key, nil
	}
	if k.fetchErr != nil {
		return jose.JSONWebKey{}, errKeysUnavailable
	}
	return jose.JSONWebKey{}, fmt.Errorf("unable to find a signing key that matches %q", kid)
}

func (k *keySet) lookup(kid string) (jose.JSONWebKey, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	key, ok := k.keys[kid]
	return key, ok
}

func (k *keySet) fetch(ctx context.Context) (map[string]jose.JSONWebKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := k.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks: HTTP %d", resp.StatusCode)
	}
	var set jose.JSONWebKeySet
	if err := json.NewDecoder(io.LimitReader(resp.Body, jwksMaxBytes)).Decode(&set); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}

	keys := make(map[string]jose.JSONWebKey, len(set.Keys))
	for _, key := range set.Keys {
		if key.KeyID == "" || (key.Use != "" && key.Use != "sig") ||
			(key.Algorithm != "" && key.Algorithm != string(jose.ES384)) {
			continue
		}
		if pub := key.Public(); pub.Valid() {
			keys[key.KeyID] = pub
		}
	}
	return keys, nil
}
