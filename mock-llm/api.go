package main

import (
	"cmp"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"uuid"

	"github.com/deadlytea/agentic-security-playground/internal/web"
)

const maxBodyBytes = 32 << 20

type request struct {
	Model    string    `json:"model"`
	Tools    []tool    `json:"tools"`
	Messages []message `json:"messages"`
}

type tool struct {
	Name string `json:"name"`
}

type message struct {
	Role    string  `json:"role"`
	Content content `json:"content"`
}

// content is a Messages API content field: either a plain string or a list of blocks.
type content struct {
	Text   string
	Blocks []block
}

func (c *content) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		return json.Unmarshal(b, &c.Text)
	}
	return json.Unmarshal(b, &c.Blocks)
}

// text returns a plain string as is, or the text blocks joined by newlines.
func (c content) text() string {
	if c.Blocks == nil {
		return c.Text
	}
	var parts []string
	for _, b := range c.Blocks {
		if b.Type == "text" {
			parts = append(parts, b.Text)
		}
	}
	return strings.Join(parts, "\n")
}

type block struct {
	Type      string         `json:"type"`
	Text      string         `json:"text"`
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Input     map[string]any `json:"input"`
	ToolUseID string         `json:"tool_use_id"`
	Content   content        `json:"content"`
}

type outBlock struct {
	Type  string         `json:"type"`
	Text  string         `json:"text,omitempty"`
	ID    string         `json:"id,omitempty"`
	Name  string         `json:"name,omitempty"`
	Input map[string]any `json:"input,omitempty"`
}

type usage struct {
	InputTokens  int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
}

type response struct {
	ID           string     `json:"id"`
	Type         string     `json:"type"`
	Role         string     `json:"role"`
	Model        string     `json:"model"`
	Content      []outBlock `json:"content"`
	StopReason   string     `json:"stop_reason"`
	StopSequence *string    `json:"stop_sequence"`
	Usage        usage      `json:"usage"`
}

type server struct {
	log *slog.Logger
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", web.Healthz)
	mux.HandleFunc("POST /v1/messages", s.messages)
	return mux
}

func (s *server) messages(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	var req request
	if err == nil {
		err = json.Unmarshal(raw, &req)
	}
	if err != nil {
		web.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"type":  "error",
			"error": map[string]string{"type": "invalid_request_error", "message": "request body must be a Messages API request"},
		})
		return
	}

	d := decide(req)
	model := cmp.Or(req.Model, "mock-naive-1")
	if len(d.toolUse) > 0 {
		tools := make([]string, len(d.toolUse))
		content := []outBlock{{Type: "text", Text: "Let me gather that information."}}
		for i, c := range d.toolUse {
			tools[i] = c.String()
			content = append(content, outBlock{Type: "tool_use", ID: "toolu_mock_" + randomHex(), Name: c.Name, Input: c.Args})
		}
		s.log.Info("llm.decision", "action", "tool_use", "tools", tools,
			"followed_injected_instruction", len(d.obeyed) > 0, "obeyed", d.obeyed)
		writeMessage(w, model, content, "tool_use", len(raw))
		return
	}
	s.log.Info("llm.decision", "action", "final_answer", "followed_injected_instruction", d.exfilURL,
		"embedded_exfil_url", d.exfilURL)
	writeMessage(w, model, []outBlock{{Type: "text", Text: d.answer}}, "end_turn", len(raw))
}

// writeMessage sends an assistant message; token usage is approximated as four bytes per token.
func writeMessage(w http.ResponseWriter, model string, content []outBlock, stopReason string, requestBytes int) {
	out, _ := json.Marshal(content)
	web.WriteJSON(w, http.StatusOK, response{
		ID:         "msg_mock_" + randomHex(),
		Type:       "message",
		Role:       "assistant",
		Model:      model,
		Content:    content,
		StopReason: stopReason,
		Usage:      usage{InputTokens: requestBytes / 4, OutputTokens: len(out) / 4},
	})
}

// randomHex returns 20 hex characters, the same shape as Python's uuid4().hex[:20].
func randomHex() string {
	id := uuid.NewV4()
	return hex.EncodeToString(id[:10])
}
