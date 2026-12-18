package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPasswordGrant(t *testing.T) {
	tests := []struct {
		name      string
		form      url.Values
		status    int
		code      string
		desc      string
		wantScope string
	}{
		{"default scopes", url.Values{"username": {"alice"}, "password": {"alice-pw"}}, 200, "", "", "files:read inventory:read"},
		{"empty scope means not provided", url.Values{"username": {"alice"}, "password": {"alice-pw"}, "scope": {""}}, 200, "", "", "files:read inventory:read"},
		{"narrowed scope", url.Values{"username": {"alice"}, "password": {"alice-pw"}, "scope": {"files:read"}}, 200, "", "", "files:read"},
		{"bad password", url.Values{"username": {"alice"}, "password": {"nope"}}, 400, "invalid_grant", "bad username or password", ""},
		{"missing password", url.Values{"username": {"alice"}}, 400, "invalid_grant", "bad username or password", ""},
		{"unknown user", url.Values{"username": {"mallory"}, "password": {"alice-pw"}}, 400, "invalid_grant", "bad username or password", ""},
		{"not entitled", url.Values{"username": {"alice"}, "password": {"alice-pw"}, "scope": {"files:read files:write admin"}}, 400, "invalid_scope", "user not entitled to: files:write admin", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hs := newHarness(t)
			tt.form.Set("grant_type", "password")
			r := hs.post(tt.form)
			if r.status != tt.status {
				t.Fatalf("status = %d, body %v", r.status, r.body)
			}
			if r.header.Get("Cache-Control") != "no-store" {
				t.Errorf("Cache-Control = %q", r.header.Get("Cache-Control"))
			}
			if tt.code != "" {
				assertOAuthError(t, r, tt.code, tt.desc)
				return
			}
			c := claimsOf(t, r.token())
			want := map[string]any{"sub": "user:alice", "aud": testIssuer, "iss": testIssuer, "scope": tt.wantScope,
				"token_use": "user", "may_act": map[string]any{"sub": "agent:research-assistant"}}
			assertClaims(t, c, want)
			assertLifetime(t, r, c, 900)
			if _, ok := r.body["issued_token_type"]; ok {
				t.Error("issued_token_type is only for token exchange")
			}
		})
	}
}

func TestClientCredentials(t *testing.T) {
	tests := []struct {
		name    string
		id      string
		secret  string
		aud     *string
		status  int
		code    string
		desc    string
		wantAud string
	}{
		{"default audience is the issuer", "agent:research-assistant", "research-secret", nil, 200, "", "", testIssuer},
		{"direct audience", "agent:research-assistant", "research-secret", ptr("mcp-server"), 200, "", "", "mcp-server"},
		{"explicit issuer audience", "svc:mcp-server", "mcp-secret", ptr(testIssuer), 200, "", "", testIssuer},
		{"audience not allowed", "agent:research-assistant", "research-secret", ptr("vault"), 400, "invalid_target", "agent:research-assistant may not request audience 'vault'", ""},
		{"mcp server has no direct audiences", "svc:mcp-server", "mcp-secret", ptr("mcp-server"), 400, "invalid_target", "svc:mcp-server may not request audience 'mcp-server'", ""},
		{"empty audience is not absent", "agent:research-assistant", "research-secret", ptr(""), 400, "invalid_target", "agent:research-assistant may not request audience ''", ""},
		{"bad secret", "agent:research-assistant", "rogue-secret", nil, 401, "invalid_client", "client authentication failed", ""},
		{"secret prefix", "agent:research-assistant", "research", nil, 401, "invalid_client", "client authentication failed", ""},
		{"unknown client", "agent:unknown", "research-secret", nil, 401, "invalid_client", "client authentication failed", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hs := newHarness(t)
			form := url.Values{"grant_type": {"client_credentials"}, "client_id": {tt.id}, "client_secret": {tt.secret}}
			if tt.aud != nil {
				form.Set("audience", *tt.aud)
			}
			r := hs.post(form)
			if r.status != tt.status {
				t.Fatalf("status = %d, body %v", r.status, r.body)
			}
			if tt.code != "" {
				assertOAuthError(t, r, tt.code, tt.desc)
				return
			}
			c := claimsOf(t, r.token())
			assertClaims(t, c, map[string]any{"sub": tt.id, "aud": tt.wantAud, "client_id": tt.id, "token_use": "client", "scope": ""})
			assertLifetime(t, r, c, 300)
			if r.body["scope"] != "" {
				t.Errorf("response scope = %v", r.body["scope"])
			}
		})
	}
}

func TestTokenExchange(t *testing.T) {
	type tokens struct{ user, research, rogue, mcp, delegated string }
	tests := []struct {
		name   string
		form   func(hs *harness, tk tokens) url.Values
		status int
		code   string
		desc   string
		claims map[string]any
		ttl    int64
	}{
		{
			name: "research agent acts for alice",
			form: func(_ *harness, tk tokens) url.Values {
				return exchangeForm(tk.user, tk.research, "mcp-server", "files:read inventory:read")
			},
			status: 200,
			claims: map[string]any{"sub": "user:alice", "aud": "mcp-server", "scope": "files:read inventory:read", "token_use": "delegated",
				"client_id": "agent:research-assistant", "act": map[string]any{"sub": "agent:research-assistant"}},
			ttl: 300,
		},
		{
			name:   "scope defaults to the delegable subset",
			form:   func(_ *harness, tk tokens) url.Values { return exchangeForm(tk.user, tk.research, "mcp-server", "") },
			status: 200,
			claims: map[string]any{"scope": "files:read inventory:read"},
			ttl:    300,
		},
		{
			name: "mcp server re-delegates to vault with a nested act chain",
			form: func(_ *harness, tk tokens) url.Values {
				return exchangeForm(tk.delegated, tk.mcp, "vault", "inventory:read")
			},
			status: 200,
			claims: map[string]any{"sub": "user:alice", "aud": "vault", "scope": "inventory:read", "token_use": "delegated", "client_id": "svc:mcp-server",
				"act": map[string]any{"sub": "svc:mcp-server", "act": map[string]any{"sub": "agent:research-assistant"}}},
			ttl: 60,
		},
		{
			name:   "re-delegation scope defaults to the policy ceiling",
			form:   func(_ *harness, tk tokens) url.Values { return exchangeForm(tk.delegated, tk.mcp, "vault", "") },
			status: 200,
			claims: map[string]any{"scope": "inventory:read"},
			ttl:    60,
		},
		{
			name: "re-delegation accepts an array aud on the subject",
			form: func(hs *harness, tk tokens) url.Values {
				subject := hs.forge(Claims{Subject: "user:alice", Audience: []string{"other", "mcp-server"}, Scope: "inventory:read",
					TokenUse: "delegated", Act: &Actor{Sub: "agent:research-assistant"}}, time.Hour)
				return exchangeForm(subject, tk.mcp, "vault", "inventory:read")
			},
			status: 200,
			claims: map[string]any{"aud": "vault"},
			ttl:    60,
		},
		{
			name:   "rogue agent has no may_act consent",
			form:   func(_ *harness, tk tokens) url.Values { return exchangeForm(tk.user, tk.rogue, "mcp-server", "") },
			status: 400, code: "invalid_grant", desc: "user:alice has not authorized agent:rogue to act on their behalf (may_act)",
		},
		{
			name:   "research agent may not target vault",
			form:   func(_ *harness, tk tokens) url.Values { return exchangeForm(tk.user, tk.research, "vault", "") },
			status: 400, code: "invalid_target", desc: "agent:research-assistant may not obtain tokens for audience 'vault'",
		},
		{
			name:   "missing audience",
			form:   func(_ *harness, tk tokens) url.Values { return exchangeForm(tk.user, tk.research, "", "") },
			status: 400, code: "invalid_target", desc: "agent:research-assistant may not obtain tokens for audience ''",
		},
		{
			name: "re-delegating a token without act",
			form: func(_ *harness, tk tokens) url.Values {
				return exchangeForm(tk.user, tk.mcp, "vault", "inventory:read")
			},
			status: 400, code: "invalid_grant", desc: "svc:mcp-server may only re-delegate tokens that already carry an act claim",
		},
		{
			name: "re-delegating a token issued to another audience",
			form: func(hs *harness, tk tokens) url.Values {
				vaultToken := hs.mustToken(exchangeForm(tk.delegated, tk.mcp, "vault", "inventory:read"))
				return exchangeForm(vaultToken, tk.mcp, "vault", "inventory:read")
			},
			status: 400, code: "invalid_grant", desc: "subject_token was not issued to svc:mcp-server (aud=vault)",
		},
		{
			name: "first-hop actor exchanging a non-user token",
			form: func(_ *harness, tk tokens) url.Values {
				return exchangeForm(tk.delegated, tk.research, "mcp-server", "")
			},
			status: 400, code: "invalid_grant", desc: "agent:research-assistant may only exchange end-user tokens",
		},
		{
			name:   "actor token is not a client credential",
			form:   func(_ *harness, tk tokens) url.Values { return exchangeForm(tk.user, tk.user, "mcp-server", "") },
			status: 400, code: "invalid_grant", desc: "actor_token must be a client credential issued to the acting workload",
		},
		{
			name: "actor without a delegation policy",
			form: func(hs *harness, tk tokens) url.Values {
				actor := hs.forge(Claims{Subject: "svc:other", Audience: []string{testIssuer}, TokenUse: "client", ClientID: "svc:other"}, time.Hour)
				return exchangeForm(tk.user, actor, "mcp-server", "")
			},
			status: 400, code: "unauthorized_client", desc: "svc:other is not permitted to act on behalf of anyone",
		},
		{
			name: "scope the user does not hold",
			form: func(_ *harness, tk tokens) url.Values {
				return exchangeForm(tk.user, tk.research, "mcp-server", "files:read files:write")
			},
			status: 400, code: "invalid_scope", desc: "scope not delegable: files:write",
		},
		{
			name: "scope above the re-delegation ceiling",
			form: func(_ *harness, tk tokens) url.Values {
				return exchangeForm(tk.delegated, tk.mcp, "vault", "files:read")
			},
			status: 400, code: "invalid_scope", desc: "scope not delegable: files:read",
		},
		{
			name: "nothing delegable",
			form: func(hs *harness, tk tokens) url.Values {
				empty := hs.mustToken(url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"alice-pw"}, "scope": {" "}})
				return exchangeForm(empty, tk.research, "mcp-server", "")
			},
			status: 400, code: "invalid_scope", desc: "no delegable scopes",
		},
		{
			name: "impersonation (no actor token) refused",
			form: func(_ *harness, tk tokens) url.Values {
				f := exchangeForm(tk.user, tk.research, "mcp-server", "")
				f.Del("actor_token")
				return f
			},
			status: 400, code: "invalid_request",
			desc: "subject_token and actor_token are both required: this IdP issues delegation tokens, never impersonation tokens",
		},
		{
			name: "unsupported token type",
			form: func(_ *harness, tk tokens) url.Values {
				f := exchangeForm(tk.user, tk.research, "mcp-server", "")
				f.Set("actor_token_type", "urn:ietf:params:oauth:token-type:id_token")
				return f
			},
			status: 400, code: "invalid_request", desc: "unsupported subject_token_type or actor_token_type",
		},
		{
			name: "jwt token type accepted",
			form: func(_ *harness, tk tokens) url.Values {
				f := exchangeForm(tk.user, tk.research, "mcp-server", "")
				f.Set("subject_token_type", tokenTypeJWT)
				return f
			},
			status: 200,
			ttl:    300,
		},
		{
			name: "tampered subject token",
			form: func(_ *harness, tk tokens) url.Values {
				return exchangeForm(tamper(t, tk.user), tk.research, "mcp-server", "")
			},
			status: 400, code: "invalid_grant", desc: "subject_token rejected: ERR_JWS_SIGNATURE_VERIFICATION_FAILED",
		},
		{
			name: "actor token signed by a foreign key",
			form: func(hs *harness, tk tokens) url.Values {
				return exchangeForm(tk.user, foreignToken(t, hs, true), "mcp-server", "")
			},
			status: 400, code: "invalid_grant", desc: "actor_token rejected: ERR_JWS_SIGNATURE_VERIFICATION_FAILED",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hs := newHarness(t)
			tk := tokens{
				user:     hs.userToken(),
				research: hs.clientToken("agent:research-assistant", "research-secret"),
				rogue:    hs.clientToken("agent:rogue", "rogue-secret"),
				mcp:      hs.clientToken("svc:mcp-server", "mcp-secret"),
			}
			tk.delegated = hs.mustToken(exchangeForm(tk.user, tk.research, "mcp-server", "files:read inventory:read"))

			r := hs.post(tt.form(hs, tk))
			if r.status != tt.status {
				t.Fatalf("status = %d, body %v", r.status, r.body)
			}
			if tt.code != "" {
				assertOAuthError(t, r, tt.code, tt.desc)
				return
			}
			c := claimsOf(t, r.token())
			assertClaims(t, c, tt.claims)
			assertLifetime(t, r, c, tt.ttl)
			if r.body["issued_token_type"] != tokenTypeAccess {
				t.Errorf("issued_token_type = %v", r.body["issued_token_type"])
			}
			if c["subject_jti"] == nil || c["subject_jti"] == "" {
				t.Error("subject_jti missing")
			}
		})
	}
}

func TestExchangeLinksSubjectJTI(t *testing.T) {
	hs := newHarness(t)
	user := hs.userToken()
	research := hs.clientToken("agent:research-assistant", "research-secret")
	c := claimsOf(t, hs.mustToken(exchangeForm(user, research, "mcp-server", "")))
	if c["subject_jti"] != claimsOf(t, user)["jti"] {
		t.Fatalf("subject_jti = %v, want the user token's jti", c["subject_jti"])
	}
}

func TestExchangeExpiryCappedBySubject(t *testing.T) {
	hs := newHarness(t)
	user := hs.userToken()
	hs.clock = hs.clock.Add(800 * time.Second)
	research := hs.clientToken("agent:research-assistant", "research-secret")
	r := hs.post(exchangeForm(user, research, "mcp-server", ""))
	if r.status != 200 {
		t.Fatalf("status = %d, body %v", r.status, r.body)
	}
	if r.body["expires_in"] != float64(100) {
		t.Fatalf("expires_in = %v, want 100 (subject token's remaining lifetime)", r.body["expires_in"])
	}
	if claimsOf(t, r.token())["exp"] != claimsOf(t, user)["exp"] {
		t.Fatal("delegated token outlives its subject token")
	}
}

func TestUnsupportedGrant(t *testing.T) {
	hs := newHarness(t)
	assertOAuthError(t, hs.post(url.Values{"grant_type": {"implicit"}}), "unsupported_grant_type", "unsupported grant_type: implicit")
}

func TestTokenIgnoresNonFormBody(t *testing.T) {
	hs := newHarness(t)
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(`{"grant_type":"password"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	hs.h.ServeHTTP(rec, req)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "unsupported_grant_type") {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
}

func TestUnexpectedErrorIsServerError(t *testing.T) {
	hs := newHarness(t)
	rec := httptest.NewRecorder()
	hs.srv.deny(rec, auditCtx{"grant", "password"}, errors.New("disk on fire"))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d", rec.Code)
	}
	if body := rec.Body.String(); !strings.Contains(body, `"error":"server_error"`) || !strings.Contains(body, `"error_description":"internal error"`) || strings.Contains(body, "disk") {
		t.Fatalf("body = %s", body)
	}
	ev := hs.lastAudit()
	if ev["event"] != "token.denied" || ev["error"] != "server_error" || ev["reason"] != "internal error" {
		t.Fatalf("audit = %v", ev)
	}
}

func TestAuditEvents(t *testing.T) {
	hs := newHarness(t)
	user := hs.userToken()
	research := hs.clientToken("agent:research-assistant", "research-secret")
	cc := hs.lastAudit()
	for _, k := range []string{"act", "may_act", "username"} {
		if _, ok := cc[k]; ok {
			t.Errorf("client_credentials audit should omit %q: %v", k, cc)
		}
	}
	if cc["client_id"] != "agent:research-assistant" || cc["scope"] != "" || cc["aud"] != testIssuer {
		t.Errorf("client_credentials audit = %v", cc)
	}

	hs.mustToken(exchangeForm(user, research, "mcp-server", "files:read"))
	issued := hs.lastAudit()
	want := map[string]any{
		"event": "token.issued", "service": "idp", "audit": true, "decision": "allow",
		"grant": grantTokenExchange, "trace_id": "trace-123", "requested_audience": "mcp-server", "requested_scope": "files:read",
		"subject": "user:alice", "actor": "agent:research-assistant", "sub": "user:alice", "aud": "mcp-server", "scope": "files:read",
		"act": map[string]any{"sub": "agent:research-assistant"}, "expires_in": float64(300),
	}
	assertClaims(t, issued, want)
	if issued["jti"] == nil || issued["ts"] == nil {
		t.Errorf("token.issued missing jti/ts: %v", issued)
	}

	rogue := hs.clientToken("agent:rogue", "rogue-secret")
	hs.post(exchangeForm(user, rogue, "mcp-server", ""))
	denied := hs.lastAudit()
	assertClaims(t, denied, map[string]any{
		"event": "token.denied", "decision": "deny", "grant": grantTokenExchange, "trace_id": "trace-123",
		"subject": "user:alice", "actor": "agent:rogue", "requested_audience": "mcp-server",
		"error": "invalid_grant", "reason": "user:alice has not authorized agent:rogue to act on their behalf (may_act)",
	})
	if _, ok := denied["requested_scope"]; ok {
		t.Errorf("empty requested_scope should be omitted: %v", denied)
	}

	hs.post(url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"wrong"}})
	assertClaims(t, hs.lastAudit(), map[string]any{"event": "token.denied", "grant": "password", "username": "alice", "error": "invalid_grant"})
}

func TestConcurrentIssuance(t *testing.T) {
	hs := newHarness(t)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(url.Values{
				"grant_type": {"password"}, "username": {"alice"}, "password": {"alice-pw"},
			}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			hs.h.ServeHTTP(rec, req)
			if rec.Code != 200 {
				t.Errorf("status = %d", rec.Code)
			}
		})
	}
	wg.Wait()
	if n := len(hs.auditEvents()); n != 16 {
		t.Fatalf("audit events = %d, want 16", n)
	}
}

func assertOAuthError(t *testing.T, r tokenResult, code, desc string) {
	t.Helper()
	if r.body["error"] != code || r.body["error_description"] != desc {
		t.Fatalf("got %d %v, want %s %q", r.status, r.body, code, desc)
	}
	if _, ok := r.body["access_token"]; ok {
		t.Fatal("error response carries a token")
	}
}

func assertClaims(t *testing.T, got, want map[string]any) {
	t.Helper()
	for k, v := range want {
		if toJSON(got[k]) != toJSON(v) {
			t.Errorf("%s = %s, want %s", k, toJSON(got[k]), toJSON(v))
		}
	}
}

func assertLifetime(t *testing.T, r tokenResult, c map[string]any, ttl int64) {
	t.Helper()
	if r.body["token_type"] != "Bearer" {
		t.Errorf("token_type = %v", r.body["token_type"])
	}
	if r.body["expires_in"] != float64(ttl) {
		t.Errorf("expires_in = %v, want %d", r.body["expires_in"], ttl)
	}
	iat, _ := c["iat"].(float64)
	if c["nbf"] != iat || c["exp"] != iat+float64(ttl) {
		t.Errorf("iat=%v nbf=%v exp=%v, want ttl %d", c["iat"], c["nbf"], c["exp"], ttl)
	}
	if jti, _ := c["jti"].(string); len(jti) != 36 {
		t.Errorf("jti = %v, want a UUID", c["jti"])
	}
	if r.body["scope"] != c["scope"] {
		t.Errorf("response scope %v != claim scope %v", r.body["scope"], c["scope"])
	}
}

func ptr[T any](v T) *T { return &v }
