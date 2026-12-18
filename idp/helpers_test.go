package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/deadlytea/agentic-security-playground/internal/audit"
)

const testIssuer = "http://idp:8080"

var testSecrets = secrets{
	alicePassword: "alice-pw",
	researchAgent: "research-secret",
	rogueAgent:    "rogue-secret",
	mcpServer:     "mcp-secret",
}

type harness struct {
	t     *testing.T
	srv   *server
	h     http.Handler
	key   jose.JSONWebKey
	logs  *bytes.Buffer
	clock time.Time
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	key, err := loadSigningKey(filepath.Join(t.TempDir(), "signing-key.json"))
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := newTokenService(testIssuer, key)
	if err != nil {
		t.Fatal(err)
	}
	hs := &harness{t: t, key: key, logs: &bytes.Buffer{}, clock: time.Unix(1_800_000_000, 0)}
	hs.srv = newServer(testIssuer, newDirectory(testSecrets), tokens, audit.NewWriter(hs.logs, "idp"))
	hs.srv.now = func() time.Time { return hs.clock }
	hs.h = hs.srv.routes()
	return hs
}

type tokenResult struct {
	status int
	header http.Header
	body   map[string]any
}

func (r tokenResult) token() string {
	s, _ := r.body["access_token"].(string)
	return s
}

func (hs *harness) post(form url.Values) tokenResult {
	hs.t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Trace-Id", "trace-123")
	rec := httptest.NewRecorder()
	hs.h.ServeHTTP(rec, req)
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		hs.t.Fatalf("response is not JSON: %v: %q", err, rec.Body.String())
	}
	return tokenResult{status: rec.Code, header: rec.Header(), body: body}
}

func (hs *harness) mustToken(form url.Values) string {
	hs.t.Helper()
	r := hs.post(form)
	if r.status != http.StatusOK {
		hs.t.Fatalf("token request failed: %d %v", r.status, r.body)
	}
	return r.token()
}

func (hs *harness) userToken() string {
	return hs.mustToken(url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {testSecrets.alicePassword}})
}

func (hs *harness) clientToken(id, secret string) string {
	return hs.mustToken(url.Values{"grant_type": {"client_credentials"}, "client_id": {id}, "client_secret": {secret}})
}

func exchangeForm(subject, actor, audience, scope string) url.Values {
	f := url.Values{
		"grant_type":         {grantTokenExchange},
		"subject_token":      {subject},
		"subject_token_type": {tokenTypeAccess},
		"actor_token":        {actor},
		"actor_token_type":   {tokenTypeAccess},
		"audience":           {audience},
	}
	if scope != "" {
		f.Set("scope", scope)
	}
	return f
}

// auditEvents returns every audit record logged so far.
func (hs *harness) auditEvents() []map[string]any {
	hs.t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(hs.logs.String()), "\n") {
		if line == "" {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			hs.t.Fatalf("audit line is not JSON: %q", line)
		}
		out = append(out, ev)
	}
	return out
}

func (hs *harness) lastAudit() map[string]any {
	hs.t.Helper()
	evs := hs.auditEvents()
	if len(evs) == 0 {
		hs.t.Fatal("no audit events")
	}
	return evs[len(evs)-1]
}

func decodeSegment(t *testing.T, token string, i int) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %q", token)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[i])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func claimsOf(t *testing.T, token string) map[string]any { return decodeSegment(t, token, 1) }

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
