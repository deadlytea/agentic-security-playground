package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func TestAuthentication(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	other := newP384(t)
	now := time.Now().Unix()

	tests := []struct {
		name       string
		token      string
		header     string
		wantStatus int
		wantCode   string
		wantDesc   string
	}{
		{"missing bearer", "", "", 401, "invalid_request", "missing bearer token"},
		{"basic scheme", "", "Basic YWxpY2U6eA==", 401, "invalid_request", "missing bearer token"},
		{"empty bearer", "", "Bearer ", 401, "invalid_token", "token rejected: malformed token"},
		{"garbage", "not-a-jwt", "", 401, "invalid_token", "token rejected: malformed token"},
		{"bad signature", signToken(t, jose.ES384, other, testKID, delegatedClaims()), "",
			401, "invalid_token", "token rejected: signature verification failed"},
		{"HS256 not allowed", signToken(t, jose.HS256, []byte(strings.Repeat("k", 32)), testKID, delegatedClaims()), "",
			401, "invalid_token", "token rejected: signing algorithm not allowed"},
		{"unknown kid", signToken(t, jose.ES384, h.idp.key, "kid-unknown", delegatedClaims()), "",
			401, "invalid_token", `token rejected: unable to find a signing key that matches "kid-unknown"`},
		{"no kid", signToken(t, jose.ES384, h.idp.key, "", delegatedClaims()), "",
			401, "invalid_token", "token rejected: token header has no kid"},
		{"wrong audience", h.idp.sign(t, with(delegatedClaims(), "aud", "http://idp:8080")), "",
			401, "invalid_token", "token rejected: invalid audience"},
		{"wrong issuer", h.idp.sign(t, with(delegatedClaims(), "iss", "http://evil")), "",
			401, "invalid_token", "token rejected: invalid issuer"},
		{"expired", h.idp.sign(t, with(delegatedClaims(), "exp", now-60)), "",
			401, "invalid_token", "token rejected: token has expired"},
		{"expired within leeway", h.idp.sign(t, with(delegatedClaims(), "exp", now-2)), "", 200, "", ""},
		{"not yet valid", h.idp.sign(t, with(delegatedClaims(), "nbf", now+60)), "",
			401, "invalid_token", "token rejected: token is not yet valid (nbf)"},
		{"missing jti", h.idp.sign(t, with(delegatedClaims(), "jti", nil)), "",
			401, "invalid_token", `token rejected: token is missing the "jti" claim`},
		{"missing exp", h.idp.sign(t, with(delegatedClaims(), "exp", nil)), "",
			401, "invalid_token", `token rejected: token is missing the "exp" claim`},
		{"null exp", h.idp.sign(t, with(delegatedClaims(), "exp", json.RawMessage("null"))), "",
			401, "invalid_token", `token rejected: token is missing the "exp" claim`},
		{"null sub", h.idp.sign(t, with(delegatedClaims(), "sub", json.RawMessage("null"))), "",
			401, "invalid_token", `token rejected: token is missing the "sub" claim`},
		{"null jti", h.idp.sign(t, with(delegatedClaims(), "jti", json.RawMessage("null"))), "",
			401, "invalid_token", `token rejected: token is missing the "jti" claim`},
		{"empty sub", h.idp.sign(t, with(delegatedClaims(), "sub", "")), "",
			401, "invalid_token", "token rejected: token has empty registered claims"},
		{"no act", h.idp.sign(t, with(delegatedClaims(), "act", nil)), "",
			401, "invalid_token", "delegation required: token has no 'act' claim, so no agent is accountable for this call"},
		{"act without sub", h.idp.sign(t, with(delegatedClaims(), "act", map[string]any{"act": map[string]any{"sub": testAgent}})), "",
			401, "invalid_token", "delegation required: token has no 'act' claim, so no agent is accountable for this call"},
		{"actor not allowlisted", h.idp.sign(t, with(delegatedClaims(), "act", map[string]any{"sub": "agent:rogue"})), "",
			403, "insufficient_scope", "actor 'agent:rogue' is not allowlisted for this server"},
		{"valid", h.token, "", 200, "", ""},
		{"lowercase scheme", "", "bearer " + h.token, 200, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			header := tt.header
			if header == "" && tt.token != "" {
				header = "Bearer " + tt.token
			}
			rec := h.send(t, header, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body %s", rec.Code, tt.wantStatus, rec.Body.String())
			}
			if tt.wantStatus == http.StatusOK {
				return
			}
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body["error"] != tt.wantCode || body["error_description"] != tt.wantDesc {
				t.Errorf("body = %v, want error=%q error_description=%q", body, tt.wantCode, tt.wantDesc)
			}
			wantHeader := `Bearer realm="mcp", error="` + tt.wantCode + `"`
			if got := rec.Header().Get("WWW-Authenticate"); got != wantHeader {
				t.Errorf("WWW-Authenticate = %q, want %q", got, wantHeader)
			}
			e := h.log.last(t, "mcp.auth")
			if e["decision"] != "deny" || e["reason"] != tt.wantDesc || e["trace_id"] != "trace-test" {
				t.Errorf("audit = %v", e)
			}
		})
	}
}

func TestCallerIdentity(t *testing.T) {
	idp := newTestIdP(t)
	auth := newAuthenticator(idp.keySet(), testIssuer, []string{"svc:mcp-server"})
	claims := with(delegatedClaims(), "act", map[string]any{"sub": "svc:mcp-server", "act": map[string]any{"sub": testAgent}})
	token := idp.sign(t, claims)

	c, err := auth.authenticate(context.Background(), "Bearer "+token)
	if err != nil {
		t.Fatal(err)
	}
	if c.subject != "user:alice" || c.jti != "jti-1" || c.token != token {
		t.Errorf("caller = %+v", c)
	}
	if !slices.Equal(c.actorChain, []any{"svc:mcp-server", testAgent}) {
		t.Errorf("actor chain = %v", c.actorChain)
	}
	if !c.hasScope("files:read") || c.hasScope("files") || c.hasScope("admin") {
		t.Errorf("scope checks wrong for %q", c.scope)
	}
}

func TestKeySetFetchesLazilyAndRateLimitsRefetch(t *testing.T) {
	idp := newTestIdP(t)
	keys := idp.keySet()
	keys.minRefresh = time.Hour
	ctx := context.Background()

	if n := idp.hits.Load(); n != 0 {
		t.Fatalf("JWKS fetched %d times before first use", n)
	}
	if _, err := keys.get(ctx, testKID); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.get(ctx, testKID); err != nil {
		t.Fatal(err)
	}
	if n := idp.hits.Load(); n != 1 {
		t.Fatalf("JWKS fetched %d times, want 1 (cached)", n)
	}

	rotated := newP384(t)
	idp.addKey("kid-2", &rotated.PublicKey)
	if _, err := keys.get(ctx, "kid-2"); err == nil {
		t.Fatal("unknown kid accepted inside the refresh window")
	}
	if n := idp.hits.Load(); n != 1 {
		t.Fatalf("JWKS refetched inside the refresh window (%d fetches)", n)
	}

	keys.minRefresh = 0
	if _, err := keys.get(ctx, "kid-2"); err != nil {
		t.Fatalf("rotated key not picked up after refresh window: %v", err)
	}
	if n := idp.hits.Load(); n != 2 {
		t.Fatalf("JWKS fetched %d times, want 2", n)
	}
}

func TestKeySetUnavailableIdP(t *testing.T) {
	idp := newTestIdP(t)
	keys := idp.keySet()
	idp.srv.Close()

	_, err := keys.get(context.Background(), testKID)
	if !errors.Is(err, errKeysUnavailable) {
		t.Fatalf("err = %v, want %v", err, errKeysUnavailable)
	}
}

func TestKeySetSkipsNonSigningKeys(t *testing.T) {
	idp := newTestIdP(t)
	enc := newP384(t)
	idp.mu.Lock()
	idp.keys = append(idp.keys,
		jose.JSONWebKey{Key: &enc.PublicKey, KeyID: "enc", Algorithm: string(jose.ECDH_ES), Use: "enc"},
		jose.JSONWebKey{Key: &enc.PublicKey, KeyID: "es256", Algorithm: string(jose.ES256), Use: "sig"},
	)
	idp.mu.Unlock()

	keys := idp.keySet()
	for _, kid := range []string{"enc", "es256"} {
		if _, err := keys.get(context.Background(), kid); err == nil {
			t.Errorf("key %q accepted", kid)
		}
	}
	key, err := keys.get(context.Background(), testKID)
	if err != nil || !key.IsPublic() {
		t.Fatalf("signing key: %v, public=%v", err, key.IsPublic())
	}
}

func TestKeySetConcurrentFirstUse(t *testing.T) {
	idp := newTestIdP(t)
	auth := newAuthenticator(idp.keySet(), testIssuer, []string{testAgent})
	token := idp.sign(t, delegatedClaims())

	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for range 20 {
		wg.Go(func() {
			_, err := auth.authenticate(context.Background(), "Bearer "+token)
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := idp.hits.Load(); n != 1 {
		t.Errorf("JWKS fetched %d times by concurrent first requests, want 1", n)
	}
}

func TestKeySetCachedLookupDoesNotWaitOnRefetch(t *testing.T) {
	idp := newTestIdP(t)
	release := make(chan struct{})
	var fetches atomic.Int32
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fetches.Add(1) > 1 {
			<-release
		}
		idp.srv.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(slow.Close)
	t.Cleanup(func() { close(release) })

	keys := newKeySet(slow.URL, slow.Client())
	keys.minRefresh = 0
	if _, err := keys.get(context.Background(), testKID); err != nil {
		t.Fatal(err)
	}

	go func() { _, _ = keys.get(context.Background(), "unknown-kid") }()
	for fetches.Load() < 2 {
		time.Sleep(time.Millisecond)
	}

	done := make(chan error, 1)
	go func() {
		_, err := keys.get(context.Background(), testKID)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("cached kid lookup blocked behind an in-flight JWKS refetch")
	}
}
