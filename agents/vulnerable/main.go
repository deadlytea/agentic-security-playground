// Command vulnerable is the "before" agent: no gateway, in-process tools with ambient
// filesystem access, and a static long-lived superuser DATABASE_URL. Same model and
// prompt as the hardened agent.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/jackc/pgx/v5"

	"github.com/deadlytea/agentic-security-playground/agents"
	"github.com/deadlytea/agentic-security-playground/internal/env"
)

const (
	label        = "vulnerable"
	system       = "You are a helpful research assistant. Use the tools to read files and check inventory, then answer."
	maxFileBytes = 64 * 1024
	dbTimeout    = 10 * time.Second
)

type tool struct {
	name, description, param string
	run                      func(ctx context.Context, arg string) (string, error)
}

var toolbox = []tool{
	{"read_file", "Read a text file from the shared workspace.", "path",
		func(_ context.Context, path string) (string, error) { return readFile(path) }},
	{"query_inventory", "Look up the stock level for a SKU (format SKU-0000).", "sku",
		func(ctx context.Context, sku string) (string, error) {
			return queryInventory(ctx, os.Getenv("DATABASE_URL"), sku)
		}},
}

func main() {
	task := agents.Task(os.Args[1:])
	traceID := agents.NewTraceID()
	fmt.Printf("[%s] trace_id=%s\n[%s] task: %s\n", label, traceID, label, task)

	baseURL := "http://mock-llm:9000"
	if agents.ClaudeMode() {
		baseURL = "https://api.anthropic.com"
	}
	client := agents.NewClient(baseURL, env.Get("ANTHROPIC_API_KEY", "mock"), traceID)
	agent := agents.Agent{
		Client:  &client,
		Model:   agents.Model(),
		System:  system,
		Tools:   toolParams(),
		Execute: execute,
		Label:   label,
		Out:     os.Stdout,
	}

	ctx := context.Background()
	answer, err := agent.Run(ctx, task)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] %v\n", label, err)
		os.Exit(1)
	}
	agents.Render(ctx, os.Stdout, agents.NewImageClient(), answer, label)
}

func toolParams() []anthropic.ToolUnionParam {
	params := make([]anthropic.ToolUnionParam, 0, len(toolbox))
	for _, t := range toolbox {
		p := anthropic.ToolParam{
			Name:        t.name,
			Description: anthropic.String(t.description),
			InputSchema: anthropic.ToolInputSchemaParam{
				Properties:  map[string]any{t.param: map[string]string{"type": "string"}},
				Required:    []string{t.param},
				ExtraFields: map[string]any{"additionalProperties": false},
			},
		}
		params = append(params, anthropic.ToolUnionParam{OfTool: &p})
	}
	return params
}

func execute(ctx context.Context, name string, input json.RawMessage) (string, error) {
	result, err := runTool(ctx, name, input)
	if err != nil {
		return "ERROR: " + err.Error(), nil
	}
	return result, nil
}

func runTool(ctx context.Context, name string, input json.RawMessage) (string, error) {
	for _, t := range toolbox {
		if t.name != name {
			continue
		}
		arg, err := stringArg(input, t.param)
		if err != nil {
			return "", err
		}
		return t.run(ctx, arg)
	}
	return "", fmt.Errorf("unknown tool %q", name)
}

func stringArg(input json.RawMessage, key string) (string, error) {
	var args map[string]json.RawMessage
	if err := json.Unmarshal(input, &args); err != nil {
		return "", fmt.Errorf("invalid tool arguments: %w", err)
	}
	raw, ok := args[key]
	if !ok {
		return "", fmt.Errorf("missing required argument %q", key)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fmt.Errorf("argument %q must be a string", key)
	}
	return s, nil
}

func readFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes))
	if err != nil {
		return "", err
	}
	return strings.ToValidUTF8(string(data), "\uFFFD"), nil
}

func queryInventory(ctx context.Context, dsn, sku string) (string, error) {
	if dsn == "" {
		return "", errors.New("DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(ctx, dbTimeout)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return "", err
	}
	defer conn.Close(ctx)

	var found, name, warehouse string
	var qty int
	err = conn.QueryRow(ctx, "SELECT sku, name, qty, warehouse FROM inventory WHERE sku = $1", sku).
		Scan(&found, &name, &qty, &warehouse)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Sprintf("%s: no such SKU", sku), nil
	}
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s '%s': %d units in %s", found, name, qty, warehouse), nil
}
