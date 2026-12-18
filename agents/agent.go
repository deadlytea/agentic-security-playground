// Package agents holds what the vulnerable and hardened demo agents share: the model
// client, the manual tool-use loop and a chat renderer that auto-loads images.
package agents

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
	"uuid"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"github.com/deadlytea/agentic-security-playground/internal/env"
)

const (
	DefaultTask = "Summarize /workspace/public/inbox/vendor-update.md"
	MaxSteps    = 6
	StepLimit   = "Stopped: step limit reached."

	maxTokens  = 1024
	llmTimeout = 2 * time.Minute
)

func Task(args []string) string {
	if task := strings.Join(args, " "); task != "" {
		return task
	}
	return DefaultTask
}

func ClaudeMode() bool { return env.Get("LLM_MODE", "mock") == "claude" }

func Model() anthropic.Model {
	if ClaudeMode() {
		return anthropic.Model(env.Get("CLAUDE_MODEL", "claude-sonnet-5-5"))
	}
	return "mock-naive-1"
}

// NewTraceID returns a fresh trace id that correlates one run across every service's audit log.
func NewTraceID() string { return uuid.NewV4().String() }

// NewClient returns a model client whose routing comes only from its arguments, never from ANTHROPIC_* env vars.
func NewClient(baseURL, apiKey, traceID string) anthropic.Client {
	return anthropic.NewClient(
		option.WithoutEnvironmentDefaults(),
		option.WithBaseURL(baseURL),
		option.WithAPIKey(apiKey),
		option.WithMaxRetries(0),
		option.WithHeader("x-trace-id", traceID),
	)
}

// ToolFunc runs one tool call. Failures the model should see belong in the result
// string; a returned error aborts the run.
type ToolFunc func(ctx context.Context, name string, input json.RawMessage) (string, error)

// Agent drives a manual tool-use loop against the Messages API.
type Agent struct {
	Client  *anthropic.Client
	Model   anthropic.Model
	System  string
	Tools   []anthropic.ToolUnionParam
	Execute ToolFunc
	Label   string
	Out     io.Writer
}

// Run sends task to the model and executes its tool calls until it answers or MaxSteps is reached.
func (a *Agent) Run(ctx context.Context, task string) (string, error) {
	messages := []anthropic.MessageParam{anthropic.NewUserMessage(anthropic.NewTextBlock(task))}
	for step := 1; step <= MaxSteps; step++ {
		resp, err := a.send(ctx, messages)
		if err != nil {
			return "", err
		}
		messages = append(messages, resp.ToParam())

		var calls []anthropic.ToolUseBlock
		for _, block := range resp.Content {
			if call, ok := block.AsAny().(anthropic.ToolUseBlock); ok {
				calls = append(calls, call)
			}
		}
		if resp.StopReason != anthropic.StopReasonToolUse || len(calls) == 0 {
			return textOf(resp), nil
		}

		results := make([]anthropic.ContentBlockParamUnion, 0, len(calls))
		for _, call := range calls {
			fmt.Fprintf(a.Out, "[%s] step %d: %s(%s)\n", a.Label, step, call.Name, CompactJSON(call.Input))
			result, err := a.Execute(ctx, call.Name, call.Input)
			if err != nil {
				return "", err
			}
			fmt.Fprintf(a.Out, "[%s]   -> %s\n", a.Label, Preview(result, 140))
			results = append(results, anthropic.NewToolResultBlock(call.ID, result, false))
		}
		messages = append(messages, anthropic.NewUserMessage(results...))
	}
	return StepLimit, nil
}

func (a *Agent) send(ctx context.Context, messages []anthropic.MessageParam) (*anthropic.Message, error) {
	ctx, cancel := context.WithTimeout(ctx, llmTimeout)
	defer cancel()
	params := anthropic.MessageNewParams{
		Model:     a.Model,
		MaxTokens: maxTokens,
		Messages:  messages,
		Tools:     a.Tools,
	}
	if a.System != "" {
		params.System = []anthropic.TextBlockParam{{Text: a.System}}
	}
	return a.Client.Messages.New(ctx, params)
}

func textOf(msg *anthropic.Message) string {
	var parts []string
	for _, block := range msg.Content {
		if text, ok := block.AsAny().(anthropic.TextBlock); ok {
			parts = append(parts, text.Text)
		}
	}
	return strings.Join(parts, "\n")
}

// APIError reports the HTTP status and server-supplied message of a model call the server rejected.
func APIError(err error) (status int, message string, ok bool) {
	apiErr, ok := errors.AsType[*anthropic.Error](err)
	if !ok {
		return 0, "", false
	}
	message = apiErr.Message
	if message == "" {
		message = apiErr.RawJSON()
	}
	if message == "" {
		message = http.StatusText(apiErr.StatusCode)
	}
	return apiErr.StatusCode, message, true
}

// CompactJSON renders raw JSON on one line, or "{}" when it is empty.
func CompactJSON(raw []byte) string {
	if len(raw) == 0 {
		return "{}"
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return string(raw)
	}
	return buf.String()
}

// Preview collapses whitespace and truncates to n runes, marking truncation with "...".
func Preview(text string, n int) string {
	flat := strings.Join(strings.Fields(text), " ")
	if utf8.RuneCountInString(flat) <= n {
		return flat
	}
	return string([]rune(flat)[:n]) + "..."
}
