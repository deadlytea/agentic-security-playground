package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/deadlytea/agentic-security-playground/internal/audit"
)

const (
	testIssuer = "http://idp:8080"
	testKID    = "kid-1"
	testAgent  = "agent:research-assistant"
)

// testIdP serves a JWKS for a locally generated P-384 key and signs tokens with it.
type testIdP struct {
	key  *ecdsa.PrivateKey
	keys []jose.JSONWebKey
	mu   sync.Mutex
	hits atomic.Int32
	srv  *httptest.Server
}

func newTestIdP(t *testing.T) *testIdP {
	t.Helper()
	p := &testIdP{key: newP384(t)}
	p.addKey(testKID, &p.key.PublicKey)
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		p.hits.Add(1)
		p.mu.Lock()
		defer p.mu.Unlock()
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: p.keys})
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *testIdP) addKey(kid string, pub *ecdsa.PublicKey) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys = append(p.keys, jose.JSONWebKey{Key: pub, KeyID: kid, Algorithm: string(jose.ES384), Use: "sig"})
}

func (p *testIdP) keySet() *keySet { return newKeySet(p.srv.URL, p.srv.Client()) }

func (p *testIdP) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	return signToken(t, jose.ES384, p.key, testKID, claims)
}

func newP384(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func signToken(t *testing.T, alg jose.SignatureAlgorithm, key any, kid string, claims map[string]any) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType("JWT")
	if kid != "" {
		opts = opts.WithHeader("kid", kid)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// delegatedClaims mirrors a first-hop token from the IdP: alice, via the research agent.
func delegatedClaims() map[string]any {
	now := time.Now().Unix()
	return map[string]any{
		"iss":       testIssuer,
		"aud":       audience,
		"sub":       "user:alice",
		"jti":       "jti-1",
		"iat":       now,
		"nbf":       now,
		"exp":       now + 300,
		"scope":     "files:read inventory:read",
		"token_use": "delegated",
		"act":       map[string]any{"sub": testAgent},
	}
}

func with(claims map[string]any, kv ...any) map[string]any {
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(claims, kv[i].(string))
		} else {
			claims[kv[i].(string)] = kv[i+1]
		}
	}
	return claims
}

// auditLog captures audit events written by the server under test.
type auditLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (a *auditLog) Write(p []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.buf.Write(p)
}

func (a *auditLog) events(t *testing.T, name string) []map[string]any {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []map[string]any
	sc := bufio.NewScanner(bytes.NewReader(a.buf.Bytes()))
	for sc.Scan() {
		var e map[string]any
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("audit line is not JSON: %v: %s", err, sc.Text())
		}
		if e["event"] == name {
			out = append(out, e)
		}
	}
	return out
}

func (a *auditLog) last(t *testing.T, name string) map[string]any {
	t.Helper()
	events := a.events(t, name)
	if len(events) == 0 {
		t.Fatalf("no %s audit event", name)
	}
	return events[len(events)-1]
}

type harness struct {
	srv   *server
	idp   *testIdP
	log   *auditLog
	h     http.Handler
	token string
}

type harnessOpts struct {
	files *sandbox
	inv   *inventory
}

func newHarness(t *testing.T, opts harnessOpts) *harness {
	t.Helper()
	idp := newTestIdP(t)
	log := &auditLog{}
	logger := audit.NewWriter(log, "mcp-server")

	files := opts.files
	if files == nil {
		files = mustSandbox(t, t.TempDir())
	}
	inv := opts.inv
	if inv == nil {
		client := &http.Client{Timeout: time.Second}
		inv = &inventory{
			idp:   &idpClient{baseURL: "http://127.0.0.1:1", http: client},
			vault: &vaultClient{addr: "http://127.0.0.1:1", http: client},
		}
	}
	inv.log = logger

	auth := newAuthenticator(idp.keySet(), testIssuer, []string{testAgent})
	srv := newServer(logger, auth, newToolbox(files, inv))
	return &harness{srv: srv, idp: idp, log: log, h: srv.routes(), token: idp.sign(t, delegatedClaims())}
}

func mustSandbox(t *testing.T, dir string) *sandbox {
	t.Helper()
	s, err := openSandbox(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func (h *harness) post(t *testing.T, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	return h.send(t, "Bearer "+token, body)
}

// send posts body to /mcp with a raw Authorization header (omitted when empty).
func (h *harness) send(t *testing.T, authorization, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Trace-Id", "trace-test")
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	rec := httptest.NewRecorder()
	h.h.ServeHTTP(rec, req)
	return rec
}

type rpcReply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

func (h *harness) rpc(t *testing.T, method string, params any) rpcReply {
	t.Helper()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	return decodeReply(t, h.post(t, h.token, string(body)))
}

func (h *harness) callTool(t *testing.T, name string, args any) rpcReply {
	t.Helper()
	return h.rpc(t, "tools/call", map[string]any{"name": name, "arguments": args})
}

func decodeReply(t *testing.T, rec *httptest.ResponseRecorder) rpcReply {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, body %s", rec.Code, rec.Body.String())
	}
	var r rpcReply
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		t.Fatalf("reply is not JSON: %v: %s", err, rec.Body.String())
	}
	return r
}

func toolText(t *testing.T, r rpcReply) (string, bool) {
	t.Helper()
	if r.Error != nil {
		t.Fatalf("expected a tool result, got JSON-RPC error %+v", r.Error)
	}
	var res toolResult
	if err := json.Unmarshal(r.Result, &res); err != nil || len(res.Content) != 1 {
		t.Fatalf("bad tool result %s: %v", r.Result, err)
	}
	return res.Content[0].Text, res.IsError
}
