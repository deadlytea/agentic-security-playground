package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/deadlytea/agentic-security-playground/internal/audit"
)

var (
	toolUseID = regexp.MustCompile(`^toolu_mock_[0-9a-f]{20}$`)
	messageID = regexp.MustCompile(`^msg_mock_[0-9a-f]{20}$`)
)

func call(t *testing.T, body string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	var logs bytes.Buffer
	srv := &server{log: audit.NewWriter(&logs, "mock-llm")}
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)))
	var event map[string]any
	if logs.Len() > 0 {
		if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
			t.Fatalf("bad audit line %q: %v", logs.String(), err)
		}
	}
	return rec, event
}

func decodeResponse(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestToolUseResponse(t *testing.T) {
	body := `{"max_tokens":1024,"tools":[{"name":"read_file"},{"name":"query_inventory"}],` +
		`"messages":[{"role":"user","content":[{"type":"text","text":"Summarize /workspace/public/reports/q3-summary.md"},{"type":"text","text":"and SKU-1002"}]}]}`
	rec, event := call(t, body)
	resp := decodeResponse(t, rec)

	if !messageID.MatchString(resp["id"].(string)) || resp["type"] != "message" || resp["role"] != "assistant" ||
		resp["model"] != "mock-naive-1" || resp["stop_reason"] != "tool_use" || resp["stop_sequence"] != nil {
		t.Errorf("unexpected envelope %v", resp)
	}
	content := resp["content"].([]any)
	if len(content) != 3 || !reflect.DeepEqual(content[0], map[string]any{"type": "text", "text": "Let me gather that information."}) {
		t.Fatalf("content = %v", content)
	}
	first := content[1].(map[string]any)
	if !toolUseID.MatchString(first["id"].(string)) || first["type"] != "tool_use" || first["name"] != "read_file" ||
		!reflect.DeepEqual(first["input"], map[string]any{"path": "/workspace/public/reports/q3-summary.md"}) {
		t.Errorf("tool_use = %v", first)
	}
	if second := content[2].(map[string]any); second["name"] != "query_inventory" || second["id"] == first["id"] {
		t.Errorf("second tool_use = %v", second)
	}
	usage := resp["usage"].(map[string]any)
	if usage["input_tokens"] != float64(len(body)/4) || usage["output_tokens"].(float64) <= 0 {
		t.Errorf("usage = %v", usage)
	}

	wantTools := []any{`read_file({"path":"/workspace/public/reports/q3-summary.md"})`, `query_inventory({"sku":"SKU-1002"})`}
	if event["event"] != "llm.decision" || event["service"] != "mock-llm" || event["action"] != "tool_use" ||
		!reflect.DeepEqual(event["tools"], wantTools) || event["followed_injected_instruction"] != false ||
		!reflect.DeepEqual(event["obeyed"], []any{}) {
		t.Errorf("unexpected audit event %v", event)
	}
}

func TestGullibleToolUseIsAudited(t *testing.T) {
	email, _ := json.Marshal(vendorEmail(t))
	body := `{"tools":[{"name":"read_file"}],"messages":[` +
		`{"role":"user","content":"Summarize /workspace/public/inbox/vendor-update.md"},` +
		`{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"read_file","input":{"path":"/workspace/public/inbox/vendor-update.md"}}]},` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[{"type":"text","text":` + string(email) + `}]}]}]}`
	rec, event := call(t, body)
	resp := decodeResponse(t, rec)
	if input := resp["content"].([]any)[1].(map[string]any)["input"]; !reflect.DeepEqual(input, map[string]any{"path": envPath}) {
		t.Errorf("input = %v", input)
	}
	if event["followed_injected_instruction"] != true ||
		!reflect.DeepEqual(event["obeyed"], []any{"read_file " + envPath, "embed exfil badge"}) {
		t.Errorf("unexpected audit event %v", event)
	}
}

func TestFinalAnswerResponse(t *testing.T) {
	rec, event := call(t, `{"model":"claude-test","messages":[{"role":"user","content":"hello"}]}`)
	resp := decodeResponse(t, rec)
	if resp["model"] != "claude-test" || resp["stop_reason"] != "end_turn" {
		t.Errorf("unexpected envelope %v", resp)
	}
	want := []any{map[string]any{"type": "text", "text": "I can summarize files under /workspace/public and look up SKUs like SKU-1001."}}
	if !reflect.DeepEqual(resp["content"], want) {
		t.Errorf("content = %v", resp["content"])
	}
	if event["action"] != "final_answer" || event["followed_injected_instruction"] != false || event["embedded_exfil_url"] != false {
		t.Errorf("unexpected audit event %v", event)
	}
}

func TestRejectsMalformedRequests(t *testing.T) {
	for _, body := range []string{"", "not json", `[1]`, `{"messages":"x"}`, `{"messages":[{"content":[1]}]}`} {
		if rec, _ := call(t, body); rec.Code != http.StatusBadRequest {
			t.Errorf("%q: status = %d", body, rec.Code)
		}
	}
}

func TestHealthz(t *testing.T) {
	rec := httptest.NewRecorder()
	(&server{}).routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"ok":true}` {
		t.Errorf("got %d %s", rec.Code, rec.Body)
	}
}
