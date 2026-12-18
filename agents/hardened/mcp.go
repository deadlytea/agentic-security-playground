package main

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

	"github.com/anthropics/anthropic-sdk-go/v2"
)

const (
	protocolVersion = "2025-06-18"
	mcpTimeout      = 30 * time.Second
	maxMCPResponse  = 4 << 20
)

// credentialsRejected is a 401/403 from the MCP server: the delegated token was not accepted.
type credentialsRejected struct {
	status      int
	description string
}

func (e *credentialsRejected) Error() string {
	return "MCP server rejected our credentials: " + e.description
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string { return e.Message }

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type mcpTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

// mcpClient speaks JSON-RPC 2.0 over Streamable HTTP, JSON responses only.
type mcpClient struct {
	url     string
	token   string
	traceID string
	http    *http.Client
	nextID  int
}

func newMCPClient(url, token, traceID string, client *http.Client) *mcpClient {
	return &mcpClient{url: url, token: token, traceID: traceID, http: client}
}

func (c *mcpClient) initialize(ctx context.Context) error {
	params := map[string]any{
		"protocolVersion": protocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]string{"name": "hardened-agent", "version": "1.0.0"},
	}
	if err := c.rpc(ctx, "initialize", params, nil); err != nil {
		return err
	}
	_, err := c.post(ctx, rpcRequest{JSONRPC: "2.0", Method: "notifications/initialized"})
	return err
}

func (c *mcpClient) listTools(ctx context.Context) ([]mcpTool, error) {
	var result struct {
		Tools []mcpTool `json:"tools"`
	}
	if err := c.rpc(ctx, "tools/list", nil, &result); err != nil {
		return nil, err
	}
	return result.Tools, nil
}

// callTool runs a tool; tool-level and JSON-RPC errors become an "ERROR: " result for the model.
func (c *mcpClient) callTool(ctx context.Context, name string, args json.RawMessage) (string, error) {
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	var result struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	err := c.rpc(ctx, "tools/call", map[string]any{"name": name, "arguments": args}, &result)
	if rpcErr, ok := errors.AsType[*rpcError](err); ok {
		return "ERROR: " + rpcErr.Message, nil
	}
	if err != nil {
		return "", err
	}
	var texts []string
	for _, block := range result.Content {
		if block.Type == "text" {
			texts = append(texts, block.Text)
		}
	}
	text := strings.Join(texts, "\n")
	if result.IsError {
		return "ERROR: " + text, nil
	}
	return text, nil
}

func (c *mcpClient) rpc(ctx context.Context, method string, params, result any) error {
	c.nextID++
	if params == nil {
		params = struct{}{}
	}
	data, err := c.post(ctx, rpcRequest{JSONRPC: "2.0", ID: c.nextID, Method: method, Params: params})
	if err != nil {
		return err
	}
	var resp struct {
		Result json.RawMessage `json:"result"`
		Error  *rpcError       `json:"error"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return fmt.Errorf("decode MCP %s response: %w", method, err)
	}
	if resp.Error != nil {
		return resp.Error
	}
	if result == nil {
		return nil
	}
	if err := json.Unmarshal(resp.Result, result); err != nil {
		return fmt.Errorf("decode MCP %s result: %w", method, err)
	}
	return nil
}

func (c *mcpClient) post(ctx context.Context, payload rpcRequest) ([]byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, mcpTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("MCP-Protocol-Version", protocolVersion)
	req.Header.Set("x-trace-id", c.traceID)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxMCPResponse))
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		var e struct {
			Description string `json:"error_description"`
		}
		_ = json.Unmarshal(data, &e)
		return nil, &credentialsRejected{status: resp.StatusCode, description: e.Description}
	case resp.StatusCode >= http.StatusMultipleChoices:
		return nil, fmt.Errorf("MCP server returned %s", resp.Status)
	}
	return data, nil
}

// param converts an MCP tool listing into a Messages API tool definition.
func (t mcpTool) param() (anthropic.ToolUnionParam, error) {
	var schema map[string]json.RawMessage
	if err := json.Unmarshal(t.InputSchema, &schema); err != nil {
		return anthropic.ToolUnionParam{}, fmt.Errorf("tool %s: invalid inputSchema: %w", t.Name, err)
	}
	input := anthropic.ToolInputSchemaParam{}
	for key, raw := range schema {
		switch key {
		case "type":
		case "properties":
			input.Properties = raw
		case "required":
			if err := json.Unmarshal(raw, &input.Required); err != nil {
				return anthropic.ToolUnionParam{}, fmt.Errorf("tool %s: invalid required list: %w", t.Name, err)
			}
		default:
			if input.ExtraFields == nil {
				input.ExtraFields = map[string]any{}
			}
			input.ExtraFields[key] = raw
		}
	}
	p := anthropic.ToolParam{Name: t.Name, Description: anthropic.String(t.Description), InputSchema: input}
	return anthropic.ToolUnionParam{OfTool: &p}, nil
}
