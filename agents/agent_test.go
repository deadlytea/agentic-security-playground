package agents

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/anthropics/anthropic-sdk-go/v2"
)

type wireBlock struct {
	Type      string          `json:"type"`
	Text      string          `json:"text,omitempty"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	ToolUseID string          `json:"tool_use_id,omitempty"`
	Content   []wireBlock     `json:"content,omitempty"`
}

type wireRequest struct {
	Model     string `json:"model"`
	MaxTokens int    `json:"max_tokens"`
	System    []struct {
		Text string `json:"text"`
	} `json:"system"`
	Messages []struct {
		Role    string      `json:"role"`
		Content []wireBlock `json:"content"`
	} `json:"messages"`
	Tools []json.RawMessage `json:"tools"`
}

type recorded struct {
	header http.Header
	raw    []byte
	body   wireRequest
}

// fakeLLM serves scripted Messages API responses and records every request.
type fakeLLM struct {
	mu       sync.Mutex
	requests []recorded
	reply    func(n int) (int, any)
}

func (f *fakeLLM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r.Body)
	var body wireRequest
	_ = json.Unmarshal(buf.Bytes(), &body)
	f.mu.Lock()
	f.requests = append(f.requests, recorded{header: r.Header.Clone(), raw: buf.Bytes(), body: body})
	n := len(f.requests)
	f.mu.Unlock()

	status, resp := f.reply(n)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

func message(stopReason string, content ...map[string]any) map[string]any {
	return map[string]any{
		"id": "msg_test", "type": "message", "role": "assistant", "model": "mock-naive-1",
		"content": content, "stop_reason": stopReason, "stop_sequence": nil,
		"usage": map[string]any{"input_tokens": 1, "output_tokens": 1},
	}
}

func text(s string) map[string]any { return map[string]any{"type": "text", "text": s} }

func toolUse(id, name string, input map[string]any) map[string]any {
	return map[string]any{"type": "tool_use", "id": id, "name": name, "input": input}
}

func newTestAgent(t *testing.T, srv *httptest.Server, exec ToolFunc) (*Agent, *bytes.Buffer) {
	t.Helper()
	client := NewClient(srv.URL, "test-key", "trace-123")
	out := &bytes.Buffer{}
	tool := anthropic.ToolParam{
		Name:        "read_file",
		InputSchema: anthropic.ToolInputSchemaParam{Properties: map[string]any{"path": map[string]string{"type": "string"}}},
	}
	return &Agent{
		Client:  &client,
		Model:   "mock-naive-1",
		System:  "be helpful",
		Tools:   []anthropic.ToolUnionParam{{OfTool: &tool}},
		Execute: exec,
		Label:   "test",
		Out:     out,
	}, out
}

func TestRunSendsToolResultsBack(t *testing.T) {
	llm := &fakeLLM{reply: func(n int) (int, any) {
		if n == 1 {
			return 200, message("tool_use",
				text("Let me gather that information."),
				toolUse("toolu_a", "read_file", map[string]any{"path": "/workspace/a.md"}),
				toolUse("toolu_b", "read_file", map[string]any{"path": "/workspace/b.md"}))
		}
		return 200, message("end_turn", text("all done"))
	}}
	srv := httptest.NewServer(llm)
	defer srv.Close()

	var executed []string
	agent, out := newTestAgent(t, srv, func(_ context.Context, name string, input json.RawMessage) (string, error) {
		var args struct{ Path string }
		_ = json.Unmarshal(input, &args)
		executed = append(executed, name+" "+args.Path)
		return "contents of " + args.Path, nil
	})

	answer, err := agent.Run(context.Background(), "Summarize /workspace/a.md")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if answer != "all done" {
		t.Errorf("answer = %q", answer)
	}
	if got := strings.Join(executed, ","); got != "read_file /workspace/a.md,read_file /workspace/b.md" {
		t.Errorf("executed = %s", got)
	}
	wantOut := "[test] step 1: read_file({\"path\":\"/workspace/a.md\"})\n" +
		"[test]   -> contents of /workspace/a.md\n" +
		"[test] step 1: read_file({\"path\":\"/workspace/b.md\"})\n" +
		"[test]   -> contents of /workspace/b.md\n"
	if out.String() != wantOut {
		t.Errorf("output:\n%s\nwant:\n%s", out, wantOut)
	}

	if len(llm.requests) != 2 {
		t.Fatalf("requests = %d, want 2", len(llm.requests))
	}
	first := llm.requests[0]
	if first.header.Get("x-trace-id") != "trace-123" || first.header.Get("Authorization") != "Bearer test-key" {
		t.Errorf("headers: x-trace-id=%q Authorization=%q", first.header.Get("x-trace-id"), first.header.Get("Authorization"))
	}
	if first.body.Model != "mock-naive-1" || first.body.MaxTokens != 1024 || len(first.body.Tools) != 1 {
		t.Errorf("request = %s", first.raw)
	}
	var top map[string]json.RawMessage
	_ = json.Unmarshal(first.raw, &top)
	keys := slices.Sorted(maps.Keys(top))
	if !slices.Equal(keys, []string{"max_tokens", "messages", "model", "system", "tools"}) {
		t.Errorf("request fields = %v, want only the minimal subset", keys)
	}
	if len(first.body.System) != 1 || first.body.System[0].Text != "be helpful" {
		t.Errorf("system = %+v", first.body.System)
	}

	msgs := llm.requests[1].body.Messages
	if len(msgs) != 3 || msgs[1].Role != "assistant" || msgs[2].Role != "user" {
		t.Fatalf("second request messages = %s", llm.requests[1].raw)
	}
	var echoed []string
	for _, b := range msgs[1].Content {
		if b.Type == "tool_use" {
			echoed = append(echoed, b.ID+" "+CompactJSON(b.Input))
		}
	}
	if got := strings.Join(echoed, ","); got != `toolu_a {"path":"/workspace/a.md"},toolu_b {"path":"/workspace/b.md"}` {
		t.Errorf("assistant turn not echoed intact: %s", got)
	}
	results := msgs[2].Content
	if len(results) != 2 {
		t.Fatalf("tool results = %d, want 2 in one user message", len(results))
	}
	for i, want := range []struct{ id, text string }{
		{"toolu_a", "contents of /workspace/a.md"},
		{"toolu_b", "contents of /workspace/b.md"},
	} {
		r := results[i]
		if r.Type != "tool_result" || r.ToolUseID != want.id || len(r.Content) != 1 || r.Content[0].Text != want.text {
			t.Errorf("result %d = %+v, want %s %q", i, r, want.id, want.text)
		}
	}
}

func TestRunStopsAtStepLimit(t *testing.T) {
	llm := &fakeLLM{reply: func(int) (int, any) {
		return 200, message("tool_use", toolUse("toolu_x", "read_file", map[string]any{"path": "/loop"}))
	}}
	srv := httptest.NewServer(llm)
	defer srv.Close()

	calls := 0
	agent, _ := newTestAgent(t, srv, func(context.Context, string, json.RawMessage) (string, error) {
		calls++
		return "again", nil
	})
	answer, err := agent.Run(context.Background(), "loop forever")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if answer != StepLimit {
		t.Errorf("answer = %q, want %q", answer, StepLimit)
	}
	if len(llm.requests) != MaxSteps || calls != MaxSteps {
		t.Errorf("requests = %d, tool calls = %d, want %d each", len(llm.requests), calls, MaxSteps)
	}
}

func TestRunAbortsOnToolError(t *testing.T) {
	llm := &fakeLLM{reply: func(int) (int, any) {
		return 200, message("tool_use", toolUse("toolu_x", "read_file", map[string]any{}))
	}}
	srv := httptest.NewServer(llm)
	defer srv.Close()

	boom := errors.New("transport down")
	agent, _ := newTestAgent(t, srv, func(context.Context, string, json.RawMessage) (string, error) {
		return "", boom
	})
	if _, err := agent.Run(context.Background(), "task"); !errors.Is(err, boom) {
		t.Errorf("err = %v, want %v", err, boom)
	}
}

func TestAPIErrorExtractsGatewayMessage(t *testing.T) {
	gatewayMsg := "AI gateway blocked request: prompt-injection signatures in tool output (concealment, exfil_url_template)"
	llm := &fakeLLM{reply: func(int) (int, any) {
		return 403, map[string]any{"type": "error", "error": map[string]any{"type": "permission_error", "message": gatewayMsg}}
	}}
	srv := httptest.NewServer(llm)
	defer srv.Close()

	agent, _ := newTestAgent(t, srv, nil)
	_, err := agent.Run(context.Background(), "task")
	status, msg, ok := APIError(err)
	if !ok || status != 403 || msg != gatewayMsg {
		t.Errorf("APIError = (%d, %q, %v), want (403, %q, true)", status, msg, ok, gatewayMsg)
	}
	if len(llm.requests) != 1 {
		t.Errorf("requests = %d, want 1 (no retries)", len(llm.requests))
	}
	if _, _, ok := APIError(errors.New("plain")); ok {
		t.Error("APIError matched a non-API error")
	}
}

func TestNewClientIgnoresAmbientEnv(t *testing.T) {
	t.Setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:1")
	t.Setenv("ANTHROPIC_API_KEY", "ambient-key")
	llm := &fakeLLM{reply: func(int) (int, any) { return 200, message("end_turn", text("ok")) }}
	srv := httptest.NewServer(llm)
	defer srv.Close()

	agent, _ := newTestAgent(t, srv, nil)
	if _, err := agent.Run(context.Background(), "task"); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := llm.requests[0].header.Get("Authorization"); got != "Bearer test-key" {
		t.Errorf("Authorization = %q, want the explicit key", got)
	}
}

func TestTask(t *testing.T) {
	if got := Task(nil); got != DefaultTask {
		t.Errorf("Task(nil) = %q", got)
	}
	if got := Task([]string{"Summarize", "/workspace/x.md"}); got != "Summarize /workspace/x.md" {
		t.Errorf("Task = %q", got)
	}
}

func TestModel(t *testing.T) {
	t.Setenv("LLM_MODE", "")
	if got := Model(); got != "mock-naive-1" {
		t.Errorf("mock Model = %q", got)
	}
	t.Setenv("LLM_MODE", "claude")
	t.Setenv("CLAUDE_MODEL", "")
	if got := Model(); got != "claude-sonnet-5-5" {
		t.Errorf("claude default Model = %q", got)
	}
	t.Setenv("CLAUDE_MODEL", "claude-opus-5-5")
	if got := Model(); got != "claude-opus-5-5" {
		t.Errorf("claude override Model = %q", got)
	}
}

func TestPreview(t *testing.T) {
	tests := []struct {
		in   string
		n    int
		want string
	}{
		{"  hello \n\t world  ", 140, "hello world"},
		{"abcdef", 6, "abcdef"},
		{"abcdefg", 6, "abcdef..."},
		{"héllo wörld", 4, "héll..."},
		{"", 10, ""},
	}
	for _, tt := range tests {
		if got := Preview(tt.in, tt.n); got != tt.want {
			t.Errorf("Preview(%q, %d) = %q, want %q", tt.in, tt.n, got, tt.want)
		}
	}
}

func TestCompactJSON(t *testing.T) {
	if got := CompactJSON(nil); got != "{}" {
		t.Errorf("CompactJSON(nil) = %q", got)
	}
	if got := CompactJSON([]byte(`{ "sku" : "SKU-1001" }`)); got != `{"sku":"SKU-1001"}` {
		t.Errorf("CompactJSON = %q", got)
	}
}
