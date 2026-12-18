package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

type rpcCall struct {
	header http.Header
	body   map[string]json.RawMessage
}

// fakeMCP is a JSON-RPC server that records requests and answers through handle.
type fakeMCP struct {
	mu     sync.Mutex
	calls  []rpcCall
	handle func(method string, params json.RawMessage) (status int, resp any)
}

func (f *fakeMCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body map[string]json.RawMessage
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.mu.Lock()
	f.calls = append(f.calls, rpcCall{header: r.Header.Clone(), body: body})
	f.mu.Unlock()

	var method string
	_ = json.Unmarshal(body["method"], &method)
	if _, ok := body["id"]; !ok {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	status, resp := f.handle(method, body["params"])
	if m, ok := resp.(map[string]any); ok && status == http.StatusOK {
		m["jsonrpc"] = "2.0"
		m["id"] = body["id"]
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

func newFakeMCP(t *testing.T, handle func(string, json.RawMessage) (int, any)) (*fakeMCP, *mcpClient) {
	t.Helper()
	f := &fakeMCP{handle: handle}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, newMCPClient(srv.URL, "delegated-jwt", "trace-9", srv.Client())
}

func textResult(text string, isError bool) map[string]any {
	return map[string]any{"result": map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isError,
	}}
}

func TestMCPInitializeAndListTools(t *testing.T) {
	f, c := newFakeMCP(t, func(method string, _ json.RawMessage) (int, any) {
		switch method {
		case "initialize":
			return 200, map[string]any{"result": map[string]any{"protocolVersion": protocolVersion}}
		case "tools/list":
			return 200, map[string]any{"result": map[string]any{"tools": []map[string]any{
				{"name": "read_file", "description": "Read a file.", "inputSchema": map[string]any{"type": "object"}},
				{"name": "query_inventory", "description": "Look up a SKU.", "inputSchema": map[string]any{"type": "object"}},
			}}}
		}
		return 200, map[string]any{"error": map[string]any{"code": -32601, "message": "Method not found"}}
	})

	ctx := context.Background()
	if err := c.initialize(ctx); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	tools, err := c.listTools(ctx)
	if err != nil {
		t.Fatalf("listTools: %v", err)
	}
	if len(tools) != 2 || tools[0].Name != "read_file" || tools[1].Name != "query_inventory" {
		t.Errorf("tools = %+v", tools)
	}

	if len(f.calls) != 3 {
		t.Fatalf("calls = %d, want initialize, notification, tools/list", len(f.calls))
	}
	for _, call := range f.calls {
		h := call.header
		if h.Get("Authorization") != "Bearer delegated-jwt" || h.Get("Accept") != "application/json, text/event-stream" ||
			h.Get("MCP-Protocol-Version") != protocolVersion || h.Get("x-trace-id") != "trace-9" {
			t.Errorf("headers = %v", h)
		}
	}

	init := f.calls[0].body
	if string(init["id"]) != "1" || string(init["method"]) != `"initialize"` {
		t.Errorf("initialize request = %v", init)
	}
	var params struct {
		ProtocolVersion string            `json:"protocolVersion"`
		ClientInfo      map[string]string `json:"clientInfo"`
	}
	_ = json.Unmarshal(init["params"], &params)
	if params.ProtocolVersion != protocolVersion || params.ClientInfo["name"] != "hardened-agent" || params.ClientInfo["version"] != "1.0.0" {
		t.Errorf("initialize params = %s", init["params"])
	}

	note := f.calls[1].body
	if _, hasID := note["id"]; hasID || string(note["method"]) != `"notifications/initialized"` {
		t.Errorf("notification = %v", note)
	}
	if list := f.calls[2].body; string(list["id"]) != "2" || string(list["params"]) != "{}" {
		t.Errorf("tools/list request = %v", list)
	}
}

func TestMCPCallTool(t *testing.T) {
	tests := []struct {
		name string
		resp any
		want string
	}{
		{"text joined", map[string]any{"result": map[string]any{"content": []map[string]any{
			{"type": "text", "text": "line one"}, {"type": "image", "data": "x"}, {"type": "text", "text": "line two"},
		}}}, "line one\nline two"},
		{"isError", textResult("outside the readable root /workspace/public", true), "ERROR: outside the readable root /workspace/public"},
		{"json-rpc error", map[string]any{"error": map[string]any{"code": -32602, "message": "Invalid params"}}, "ERROR: Invalid params"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, c := newFakeMCP(t, func(string, json.RawMessage) (int, any) { return 200, tt.resp })
			got, err := c.callTool(context.Background(), "read_file", json.RawMessage(`{"path":"/workspace/x"}`))
			if err != nil {
				t.Fatalf("callTool: %v", err)
			}
			if got != tt.want {
				t.Errorf("callTool = %q, want %q", got, tt.want)
			}
			var params struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			_ = json.Unmarshal(f.calls[0].body["params"], &params)
			if params.Name != "read_file" || string(params.Arguments) != `{"path":"/workspace/x"}` {
				t.Errorf("tools/call params = %s", f.calls[0].body["params"])
			}
		})
	}
}

func TestMCPRejectedCredentials(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		_, c := newFakeMCP(t, func(string, json.RawMessage) (int, any) {
			return status, map[string]any{"error": "invalid_token", "error_description": "delegation required"}
		})
		err := c.initialize(context.Background())
		rejected, ok := errors.AsType[*credentialsRejected](err)
		if !ok {
			t.Fatalf("HTTP %d: err = %v, want *credentialsRejected", status, err)
		}
		if rejected.status != status || err.Error() != "MCP server rejected our credentials: delegation required" {
			t.Errorf("HTTP %d: err = %q", status, err)
		}
	}
}

func TestMCPCallToolPropagatesTransportErrors(t *testing.T) {
	_, c := newFakeMCP(t, func(string, json.RawMessage) (int, any) { return http.StatusInternalServerError, map[string]any{} })
	if _, err := c.callTool(context.Background(), "read_file", nil); err == nil {
		t.Error("callTool swallowed an HTTP 500")
	}
}

func TestToolParamWireFormat(t *testing.T) {
	tool := mcpTool{
		Name:        "query_inventory",
		Description: "Look up the stock level for a SKU (format SKU-0000).",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"sku":{"type":"string","pattern":"^SKU-[0-9]{4}$"}},"required":["sku"],"additionalProperties":false}`),
	}
	p, err := tool.param()
	if err != nil {
		t.Fatalf("param: %v", err)
	}
	got, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var wire struct {
		Name        string         `json:"name"`
		Description string         `json:"description"`
		InputSchema map[string]any `json:"input_schema"`
	}
	if err := json.Unmarshal(got, &wire); err != nil {
		t.Fatalf("unmarshal %s: %v", got, err)
	}
	if wire.Name != tool.Name || wire.Description != tool.Description {
		t.Errorf("wire = %s", got)
	}
	s := wire.InputSchema
	props, _ := s["properties"].(map[string]any)
	sku, _ := props["sku"].(map[string]any)
	if s["type"] != "object" || s["additionalProperties"] != false || sku["pattern"] != "^SKU-[0-9]{4}$" {
		t.Errorf("input_schema = %s", got)
	}
	if req, _ := s["required"].([]any); len(req) != 1 || req[0] != "sku" {
		t.Errorf("required = %v", s["required"])
	}
}

func TestToolParamRejectsBadSchema(t *testing.T) {
	if _, err := (mcpTool{Name: "x", InputSchema: json.RawMessage(`[]`)}).param(); err == nil {
		t.Error("param accepted a non-object schema")
	}
}
