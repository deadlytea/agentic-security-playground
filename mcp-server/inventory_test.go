package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/deadlytea/agentic-security-playground/internal/audit"
)

// fakeIdP issues "own-token" for client credentials and "vault-jwt" for the exchange,
// recording what it was sent, or refuses a grant when told to.
type fakeIdP struct {
	refuse     string
	refuseBody string
	exchange   map[string]string
	traceIDs   []string
}

func (f *fakeIdP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/token" || r.ParseForm() != nil {
		http.NotFound(w, r)
		return
	}
	f.traceIDs = append(f.traceIDs, r.Header.Get("X-Trace-Id"))
	grant := r.PostForm.Get("grant_type")
	if grant == f.refuse {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(f.refuseBody))
		return
	}
	switch grant {
	case "client_credentials":
		if r.PostForm.Get("client_id") != "svc:mcp-server" || r.PostForm.Get("client_secret") != "s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"client authentication failed"}`))
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"own-token","token_type":"Bearer"}`))
	case grantTokenExchange:
		f.exchange = map[string]string{}
		for k := range r.PostForm {
			f.exchange[k] = r.PostForm.Get(k)
		}
		_, _ = w.Write([]byte(`{"access_token":"vault-jwt","token_type":"Bearer"}`))
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

// fakeVault accepts role mcp-inventory with "vault-jwt" and leases credentials to token "hvs.1".
type fakeVault struct {
	loginStatus, credsStatus int
	loginBody, credsBody     string
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/jwt/login":
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		if f.loginStatus != 0 {
			w.WriteHeader(f.loginStatus)
			_, _ = w.Write([]byte(f.loginBody))
			return
		}
		if in["role"] != "mcp-inventory" || in["jwt"] != "vault-jwt" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["bad role or jwt"]}`))
			return
		}
		_, _ = w.Write([]byte(`{"auth":{"client_token":"hvs.1","lease_duration":60}}`))
	case r.Method == http.MethodGet && r.URL.Path == "/v1/database/creds/inventory-readonly":
		if f.credsStatus != 0 {
			w.WriteHeader(f.credsStatus)
			_, _ = w.Write([]byte(f.credsBody))
			return
		}
		if r.Header.Get("X-Vault-Token") != "hvs.1" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		_, _ = w.Write([]byte(`{"lease_id":"database/creds/inventory-readonly/abc","lease_duration":60,` +
			`"data":{"username":"v-jwt-inv-123","password":"pw"}}`))
	default:
		http.NotFound(w, r)
	}
}

type fakeStore struct {
	items map[string]stockItem
	err   error
	cred  dbCredential
}

func (f *fakeStore) lookup(_ context.Context, cred dbCredential, sku string) (stockItem, bool, error) {
	f.cred = cred
	if f.err != nil {
		return stockItem{}, false, f.err
	}
	it, ok := f.items[sku]
	return it, ok, nil
}

type inventoryFixture struct {
	idp   *fakeIdP
	vault *fakeVault
	store *fakeStore
	inv   *inventory
}

func newInventoryFixture(t *testing.T) *inventoryFixture {
	t.Helper()
	f := &inventoryFixture{
		idp:   &fakeIdP{},
		vault: &fakeVault{},
		store: &fakeStore{items: map[string]stockItem{
			"SKU-1001": {sku: "SKU-1001", name: "Titanium hinge bracket", qty: 42, warehouse: "YYZ-1"},
		}},
	}
	idpSrv := httptest.NewServer(f.idp)
	vaultSrv := httptest.NewServer(f.vault)
	t.Cleanup(idpSrv.Close)
	t.Cleanup(vaultSrv.Close)
	f.inv = &inventory{
		idp:   &idpClient{baseURL: idpSrv.URL, clientID: "svc:mcp-server", clientSecret: "s3cret", http: idpSrv.Client()},
		vault: &vaultClient{addr: vaultSrv.URL, role: "mcp-inventory", credsPath: "database/creds/inventory-readonly", http: vaultSrv.Client()},
		store: f.store,
	}
	return f
}

func TestQueryInventory(t *testing.T) {
	tests := []struct {
		name      string
		setup     func(f *inventoryFixture)
		sku       string
		want      string
		wantDeny  string
		wantFails string
	}{
		{
			name: "found",
			sku:  "SKU-1001",
			want: "SKU-1001 'Titanium hinge bracket': 42 units in YYZ-1 (queried as ephemeral DB user v-jwt-inv-123, lease TTL 60s)",
		},
		{name: "no such sku", sku: "SKU-9999", want: "SKU-9999: no such SKU"},
		{
			name: "idp refuses client credentials",
			setup: func(f *inventoryFixture) {
				f.idp.refuse = "client_credentials"
				f.idp.refuseBody = `{"error":"invalid_client","error_description":"client authentication failed"}`
			},
			wantDeny: "IdP refused token request: client authentication failed",
		},
		{
			name: "idp refuses exchange",
			setup: func(f *inventoryFixture) {
				f.idp.refuse = grantTokenExchange
				f.idp.refuseBody = `{"error":"invalid_grant","error_description":"svc:mcp-server may only re-delegate tokens that already carry an act claim"}`
			},
			wantDeny: "IdP refused token request: svc:mcp-server may only re-delegate tokens that already carry an act claim",
		},
		{
			name: "idp error without JSON body",
			setup: func(f *inventoryFixture) {
				f.idp.refuse = "client_credentials"
				f.idp.refuseBody = "<html>bad gateway</html>"
			},
			wantDeny: "IdP refused token request: HTTP 400 Bad Request",
		},
		{
			name: "vault login denied",
			setup: func(f *inventoryFixture) {
				f.vault.loginStatus = http.StatusBadRequest
				f.vault.loginBody = `{"errors":["error validating claims: claim \"/act/act/sub\" does not match any associated bound claim values"]}`
			},
			wantDeny: `Vault login denied: error validating claims: claim "/act/act/sub" does not match any associated bound claim values`,
		},
		{
			name: "vault refuses credentials",
			setup: func(f *inventoryFixture) {
				f.vault.credsStatus = http.StatusForbidden
				f.vault.credsBody = `{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`
			},
			wantDeny: "Vault refused DB credentials: 1 error occurred:\n\t* permission denied\n\n",
		},
		{
			name: "vault error without body",
			setup: func(f *inventoryFixture) {
				f.vault.credsStatus = http.StatusServiceUnavailable
			},
			wantDeny: "Vault refused DB credentials: HTTP 503",
		},
		{
			name:      "database error",
			setup:     func(f *inventoryFixture) { f.store.err = errors.New("connection refused") },
			sku:       "SKU-1001",
			wantFails: "database error",
		},
		{
			name: "vault lease without credentials",
			setup: func(f *inventoryFixture) {
				f.vault.credsStatus = http.StatusOK
				f.vault.credsBody = `{"lease_id":"x","data":{}}`
			},
			wantFails: "vault error",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newInventoryFixture(t)
			if tt.setup != nil {
				tt.setup(f)
			}
			log := &auditLog{}
			f.inv.log = audit.NewWriter(log, "mcp-server")
			sku := tt.sku
			if sku == "" {
				sku = "SKU-1001"
			}

			got, err := f.inv.query(context.Background(), caller{token: "caller-token", traceID: "trace-inv"}, sku)
			switch {
			case tt.wantDeny != "":
				pe, ok := errors.AsType[*policyError](err)
				if !ok || pe.reason != tt.wantDeny {
					t.Fatalf("err = %v, want denial %q", err, tt.wantDeny)
				}
			case tt.wantFails != "":
				tf, ok := errors.AsType[*toolFailure](err)
				if !ok || tf.category != tt.wantFails {
					t.Fatalf("err = %v, want failure %q", err, tt.wantFails)
				}
			default:
				if err != nil || got != tt.want {
					t.Fatalf("query = %q, %v; want %q", got, err, tt.want)
				}
				e := log.last(t, "vault.credentials_issued")
				if e["decision"] != "allow" || e["trace_id"] != "trace-inv" || e["db_user"] != "v-jwt-inv-123" ||
					e["lease_id"] != "database/creds/inventory-readonly/abc" || e["lease_ttl_s"] != float64(60) {
					t.Errorf("audit = %v", e)
				}
				if f.store.cred.password != "pw" {
					t.Errorf("store got credential %+v", f.store.cred)
				}
			}
		})
	}
}

func TestQueryInventoryExchangeRequest(t *testing.T) {
	f := newInventoryFixture(t)
	f.inv.log = audit.NewWriter(&auditLog{}, "mcp-server")
	if _, err := f.inv.query(context.Background(), caller{token: "caller-token", traceID: "trace-inv"}, "SKU-1001"); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"grant_type":         grantTokenExchange,
		"subject_token":      "caller-token",
		"subject_token_type": tokenTypeAccess,
		"actor_token":        "own-token",
		"actor_token_type":   tokenTypeAccess,
		"audience":           "vault",
		"scope":              "inventory:read",
	}
	for k, v := range want {
		if f.idp.exchange[k] != v {
			t.Errorf("exchange %s = %q, want %q", k, f.idp.exchange[k], v)
		}
	}
	if len(f.idp.traceIDs) != 2 || f.idp.traceIDs[0] != "trace-inv" || f.idp.traceIDs[1] != "trace-inv" {
		t.Errorf("x-trace-id not forwarded: %v", f.idp.traceIDs)
	}
}

func TestQueryInventoryThroughRPC(t *testing.T) {
	tests := []struct {
		name         string
		setup        func(f *inventoryFixture)
		wantText     string
		wantIsError  bool
		wantDecision string
	}{
		{
			name:         "allowed",
			wantText:     "SKU-1001 'Titanium hinge bracket': 42 units",
			wantDecision: "allow",
		},
		{
			name: "vault denial",
			setup: func(f *inventoryFixture) {
				f.vault.loginStatus = http.StatusForbidden
				f.vault.loginBody = `{"errors":["permission denied"]}`
			},
			wantText:     "Access denied by policy: Vault login denied: permission denied",
			wantIsError:  true,
			wantDecision: "deny",
		},
		{
			name:         "database failure hides details",
			setup:        func(f *inventoryFixture) { f.store.err = errors.New("dial tcp 10.0.0.5:5432: connection refused") },
			wantText:     "Tool failed: database error",
			wantIsError:  true,
			wantDecision: "error",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newInventoryFixture(t)
			if tt.setup != nil {
				tt.setup(f)
			}
			h := newHarness(t, harnessOpts{inv: f.inv})
			text, isError := toolText(t, h.callTool(t, "query_inventory", map[string]any{"sku": "SKU-1001"}))
			if isError != tt.wantIsError || !strings.HasPrefix(text, tt.wantText) {
				t.Fatalf("result = %q (isError=%v)", text, isError)
			}
			if tt.wantDecision == "error" && strings.Contains(text, "10.0.0.5") {
				t.Errorf("internal error leaked to caller: %q", text)
			}
			e := h.log.last(t, "mcp.tool_call")
			if e["decision"] != tt.wantDecision || e["tool"] != "query_inventory" {
				t.Errorf("audit = %v", e)
			}
			if tt.wantDecision == "error" && !strings.Contains(e["reason"].(string), "connection refused") {
				t.Errorf("audit reason should carry the full error: %v", e["reason"])
			}
		})
	}
}
