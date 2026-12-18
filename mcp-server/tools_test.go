package main

import (
	"strings"
	"testing"
)

// The RE2 path pattern must accept exactly what the Python original's lookahead pattern
// ^/workspace/(?!.*\.\.)[A-Za-z0-9._/-]{1,200}$ accepted. Check every short string over an
// alphabet covering each character class, plus the length boundaries.
func TestReadFilePathMatchesPythonPattern(t *testing.T) {
	schema := mustCompileSchema("read_file", readFileSchema)
	python := func(s string) bool {
		if len(s) < 1 || len(s) > 200 || strings.Contains(s, "..") {
			return false
		}
		return strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/-") == ""
	}
	check := func(s string) {
		got := schema.Validate(map[string]any{"path": "/workspace/" + s}) == nil
		if got != python(s) {
			t.Errorf("path %q: accepted=%v, Python accepted=%v", "/workspace/"+s, got, python(s))
		}
	}

	alphabet := []string{"a", ".", "/", "-", "~"}
	var walk func(prefix string, depth int)
	walk = func(prefix string, depth int) {
		check(prefix)
		if depth == 0 {
			return
		}
		for _, c := range alphabet {
			walk(prefix+c, depth-1)
		}
	}
	walk("", 6)

	for _, s := range []string{
		strings.Repeat("a", 200), strings.Repeat("a", 201), strings.Repeat("a.", 100), strings.Repeat("a.", 100) + "a",
		"public/reports/q3-summary.md", "public/../config/app.env", "public/.hidden", "public/x\n", "public/caf\u00e9",
	} {
		check(s)
	}
}

func TestToolCallValidation(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	tests := []struct {
		name       string
		tool       string
		args       any
		wantErr    string
		wantReason string
	}{
		{"extra argument", "read_file", map[string]any{"path": "/workspace/public/reports/q3-summary.md", "mode": "raw"},
			"Invalid params: additional properties 'mode' not allowed", "schema_violation"},
		{"path traversal", "read_file", map[string]any{"path": "/workspace/public/../config/app.env"},
			"Invalid params: '/workspace/public/../config/app.env' does not match pattern", "schema_violation"},
		{"outside /workspace", "read_file", map[string]any{"path": "/home/alice/.ssh/id_ed25519"},
			"Invalid params: '/home/alice/.ssh/id_ed25519' does not match pattern", "schema_violation"},
		{"missing path", "read_file", nil, "Invalid params: missing property 'path'", "schema_violation"},
		{"wrong type", "read_file", map[string]any{"path": 7}, "Invalid params: got number, want string", "schema_violation"},
		{"arguments not an object", "read_file", []any{"x"}, "Invalid params: got array, want object", "schema_violation"},
		{"bad sku", "query_inventory", map[string]any{"sku": "SKU-12"},
			"Invalid params: 'SKU-12' does not match pattern '^SKU-[0-9]{4}$'", "schema_violation"},
		{"sql in sku", "query_inventory", map[string]any{"sku": "SKU-1001' OR '1'='1"},
			"Invalid params: ", "schema_violation"},
		{"unknown tool", "exec_shell", map[string]any{}, "Unknown tool: exec_shell", "unknown_tool"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := h.callTool(t, tt.tool, tt.args)
			if r.Error == nil || r.Error.Code != codeInvalidParams || !strings.HasPrefix(r.Error.Message, tt.wantErr) {
				t.Fatalf("error = %+v, want -32602 %q...", r.Error, tt.wantErr)
			}
			e := h.log.last(t, "mcp.tool_call")
			if e["decision"] != "deny" || e["reason"] != tt.wantReason || e["tool"] != tt.tool ||
				e["sub"] != "user:alice" || e["jti"] != "jti-1" || e["trace_id"] != "trace-test" {
				t.Errorf("audit = %v", e)
			}
			if tt.wantReason == "schema_violation" {
				if details, _ := e["details"].([]any); len(details) == 0 {
					t.Errorf("schema_violation audit has no details: %v", e)
				}
			}
		})
	}
}

func TestValidPathPassesSchemaAndReachesPolicy(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	text, isError := toolText(t, h.callTool(t, "read_file", map[string]any{"path": "/workspace/config/app.env"}))
	if !isError || !strings.HasPrefix(text, "Access denied by policy: /workspace/config/app.env is outside the readable root ") {
		t.Errorf("result = %q (isError=%v)", text, isError)
	}
	e := h.log.last(t, "mcp.tool_call")
	if e["decision"] != "deny" || !strings.Contains(e["reason"].(string), "is outside the readable root") {
		t.Errorf("audit = %v", e)
	}
	args, _ := e["arguments"].(map[string]any)
	if args["path"] != "/workspace/config/app.env" {
		t.Errorf("audit arguments = %v", e["arguments"])
	}
}

func TestMissingScope(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	h.token = h.idp.sign(t, with(delegatedClaims(), "scope", "inventory:read"))

	text, isError := toolText(t, h.callTool(t, "read_file", map[string]any{"path": "/workspace/public/a.md"}))
	if !isError || text != "Access denied: token lacks scope files:read" {
		t.Errorf("result = %q (isError=%v)", text, isError)
	}
	if e := h.log.last(t, "mcp.tool_call"); e["decision"] != "deny" || e["reason"] != "missing_scope:files:read" {
		t.Errorf("audit = %v", e)
	}
}

func TestSchemaMessagesCapped(t *testing.T) {
	schema := mustCompileSchema("many", `{"type":"object","properties":{
		"a":{"type":"string"},"b":{"type":"string"},"c":{"type":"string"},
		"d":{"type":"string"},"e":{"type":"string"},"f":{"type":"string"}}}`)
	err := schema.Validate(map[string]any{"a": 1, "b": 1, "c": 1, "d": 1, "e": 1, "f": 1})
	if all := schemaMessages(err, 100); len(all) != 6 {
		t.Fatalf("got %d messages, want 6: %q", len(all), all)
	}
	if capped := schemaMessages(err, maxSchemaMessages); len(capped) != maxSchemaMessages {
		t.Errorf("got %d messages, want %d", len(capped), maxSchemaMessages)
	}
}
