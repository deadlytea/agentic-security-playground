package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestJSONRPCEnvelope(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	tests := []struct {
		name     string
		body     string
		wantID   string
		wantCode int
		wantMsg  string
	}{
		{"parse error", `{"jsonrpc":`, "null", codeParseError, "Parse error"},
		{"empty body", ``, "null", codeParseError, "Parse error"},
		{"array", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, "null", codeInvalidRequest, "Invalid Request"},
		{"null", `null`, "null", codeInvalidRequest, "Invalid Request"},
		{"wrong version", `{"jsonrpc":"1.0","id":7,"method":"ping"}`, "7", codeInvalidRequest, "Invalid Request"},
		{"missing version", `{"id":"a","method":"ping"}`, `"a"`, codeInvalidRequest, "Invalid Request"},
		{"method not a string", `{"jsonrpc":"2.0","id":2,"method":5}`, "2", codeInvalidRequest, "Invalid Request"},
		{"method null", `{"jsonrpc":"2.0","id":2,"method":null}`, "2", codeInvalidRequest, "Invalid Request"},
		{"missing method", `{"jsonrpc":"2.0","id":3}`, "3", codeInvalidRequest, "Invalid Request"},
		{"unknown method", `{"jsonrpc":"2.0","id":4,"method":"resources/list"}`, "4", codeMethodNotFound, "Method not found: resources/list"},
		{"null id is a request", `{"jsonrpc":"2.0","id":null,"method":"nope"}`, "null", codeMethodNotFound, "Method not found: nope"},
		{"params not an object", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":[1]}`, "5", codeInvalidParams, "Invalid params: params must be an object"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := decodeReply(t, h.post(t, h.token, tt.body))
			if r.JSONRPC != "2.0" || string(r.ID) != tt.wantID {
				t.Errorf("envelope jsonrpc=%q id=%s, want id %s", r.JSONRPC, r.ID, tt.wantID)
			}
			if r.Error == nil || r.Error.Code != tt.wantCode || r.Error.Message != tt.wantMsg {
				t.Errorf("error = %+v, want %d %q", r.Error, tt.wantCode, tt.wantMsg)
			}
			if r.Result != nil {
				t.Errorf("unexpected result %s", r.Result)
			}
		})
	}
}

func TestNotificationGets202(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	for _, body := range []string{
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read_file"}}`,
	} {
		rec := h.post(t, h.token, body)
		if rec.Code != http.StatusAccepted || rec.Body.Len() != 0 {
			t.Errorf("%s: status %d body %q, want 202 and empty", body, rec.Code, rec.Body.String())
		}
	}
	if n := len(h.log.events(t, "mcp.tool_call")); n != 0 {
		t.Errorf("notification ran a tool call (%d audit events)", n)
	}
}

func TestIDRoundTrip(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	for _, id := range []string{`"req-1"`, `0`, `9007199254740993`, `-1.5e3`, `""`} {
		r := decodeReply(t, h.post(t, h.token, `{"jsonrpc":"2.0","id":`+id+`,"method":"ping"}`))
		if string(r.ID) != id {
			t.Errorf("id %s came back as %s", id, r.ID)
		}
		if string(r.Result) != "{}" {
			t.Errorf("ping result = %s, want {}", r.Result)
		}
	}
}

func TestInitialize(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	r := h.rpc(t, "initialize", map[string]any{"protocolVersion": protocolVersion})
	var res struct {
		ProtocolVersion string `json:"protocolVersion"`
		Capabilities    struct {
			Tools map[string]bool `json:"tools"`
		} `json:"capabilities"`
		ServerInfo map[string]string `json:"serverInfo"`
	}
	if err := json.Unmarshal(r.Result, &res); err != nil {
		t.Fatal(err)
	}
	if res.ProtocolVersion != "2025-06-18" || res.ServerInfo["name"] != "workshop-fs-mcp" ||
		res.ServerInfo["version"] != "1.0.0" || res.Capabilities.Tools["listChanged"] {
		t.Errorf("initialize result = %s", r.Result)
	}
	if _, ok := res.Capabilities.Tools["listChanged"]; !ok {
		t.Errorf("capabilities.tools.listChanged missing: %s", r.Result)
	}

	e := h.log.last(t, "mcp.session")
	chain, _ := e["actor_chain"].([]any)
	if e["decision"] != "allow" || e["sub"] != "user:alice" || e["trace_id"] != "trace-test" ||
		e["scope"] != "files:read inventory:read" || len(chain) != 1 || chain[0] != testAgent {
		t.Errorf("mcp.session audit = %v", e)
	}
}

func TestToolsList(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	r := h.rpc(t, "tools/list", nil)
	var res struct {
		Tools []struct {
			Name        string         `json:"name"`
			Description string         `json:"description"`
			InputSchema map[string]any `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(r.Result, &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Tools) != 2 || res.Tools[0].Name != "read_file" || res.Tools[1].Name != "query_inventory" {
		t.Fatalf("tools = %s", r.Result)
	}
	for _, tool := range res.Tools {
		if tool.Description == "" || tool.InputSchema["type"] != "object" || tool.InputSchema["additionalProperties"] != false {
			t.Errorf("tool %s advertised incompletely: %+v", tool.Name, tool)
		}
	}

	path := res.Tools[0].InputSchema["properties"].(map[string]any)["path"].(map[string]any)
	pattern, _ := path["pattern"].(string)
	if _, err := regexp.Compile(pattern); err != nil {
		t.Errorf("advertised pattern %q is not RE2: %v", pattern, err)
	}
	if pattern != `^/workspace/\.?(?:[A-Za-z0-9_/-]+\.?)*$` || path["maxLength"] != float64(211) {
		t.Errorf("advertised path schema differs from the validated one: %v", path)
	}
}

func TestHealthzAndRouting(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	tests := []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/healthz", http.StatusOK},
		{http.MethodGet, "/mcp", http.StatusMethodNotAllowed},
		{http.MethodPost, "/other", http.StatusNotFound},
	}
	for _, tt := range tests {
		rec := httptest.NewRecorder()
		h.h.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, nil))
		if rec.Code != tt.want {
			t.Errorf("%s %s = %d, want %d", tt.method, tt.path, rec.Code, tt.want)
		}
	}
}

func TestTraceIDGeneratedWhenAbsent(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{}`))
	h.h.ServeHTTP(httptest.NewRecorder(), req)

	id, _ := h.log.last(t, "mcp.auth")["trace_id"].(string)
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(id) {
		t.Errorf("generated trace_id %q is not a v4 UUID", id)
	}
}

func TestOversizedBodyRejected(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	rec := h.post(t, h.token, `{"jsonrpc":"2.0","id":1,"method":"ping","pad":"`+strings.Repeat("x", maxBodyBytes)+`"}`)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want 413", rec.Code)
	}
}
