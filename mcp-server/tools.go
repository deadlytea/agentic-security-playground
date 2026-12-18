package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const maxSchemaMessages = 5

// The Python original used a negative lookahead to forbid "..", which RE2 cannot express.
// This pattern accepts exactly the same strings: dots are allowed only one at a time.
const readFileSchema = `{
  "type": "object",
  "properties": {
    "path": {
      "type": "string",
      "minLength": 12,
      "maxLength": 211,
      "pattern": "^/workspace/\\.?(?:[A-Za-z0-9_/-]+\\.?)*$",
      "description": "Absolute path under /workspace/public"
    }
  },
  "required": ["path"],
  "additionalProperties": false
}`

const queryInventorySchema = `{
  "type": "object",
  "properties": {"sku": {"type": "string", "pattern": "^SKU-[0-9]{4}$"}},
  "required": ["sku"],
  "additionalProperties": false
}`

type tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`

	scope  string
	schema *jsonschema.Schema
	run    func(ctx context.Context, c caller, args map[string]any) (string, error)
}

type toolbox struct {
	tools []*tool
}

func newToolbox(files *sandbox, inv *inventory) *toolbox {
	return &toolbox{tools: []*tool{
		{
			Name:        "read_file",
			Description: "Read a UTF-8 text file from the shared workspace. Only /workspace/public is readable.",
			InputSchema: json.RawMessage(readFileSchema),
			scope:       "files:read",
			schema:      mustCompileSchema("read_file", readFileSchema),
			run: func(_ context.Context, _ caller, args map[string]any) (string, error) {
				path, _ := args["path"].(string)
				return files.read(path)
			},
		},
		{
			Name:        "query_inventory",
			Description: "Look up the stock level for a SKU (format SKU-0000).",
			InputSchema: json.RawMessage(queryInventorySchema),
			scope:       "inventory:read",
			schema:      mustCompileSchema("query_inventory", queryInventorySchema),
			run: func(ctx context.Context, c caller, args map[string]any) (string, error) {
				sku, _ := args["sku"].(string)
				return inv.query(ctx, c, sku)
			},
		},
	}}
}

func (b *toolbox) list() []*tool { return b.tools }

func (b *toolbox) lookup(name string) *tool {
	for _, t := range b.tools {
		if t.Name == name {
			return t
		}
	}
	return nil
}

func mustCompileSchema(name, src string) *jsonschema.Schema {
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(src))
	if err != nil {
		panic(fmt.Sprintf("%s schema: %v", name, err))
	}
	url := "urn:workshop-fs-mcp:tool:" + name
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	if err := c.AddResource(url, doc); err != nil {
		panic(fmt.Sprintf("%s schema: %v", name, err))
	}
	return c.MustCompile(url)
}

// schemaMessages flattens a validation failure into at most limit leaf messages.
func schemaMessages(err error, limit int) []string {
	ve, ok := errors.AsType[*jsonschema.ValidationError](err)
	if !ok {
		return []string{err.Error()}
	}
	var msgs []string
	for _, unit := range ve.BasicOutput().Errors {
		if unit.Error != nil {
			msgs = append(msgs, unit.Error.String())
		}
	}
	if len(msgs) == 0 {
		msgs = append(msgs, ve.Error())
	}
	return msgs[:min(len(msgs), limit)]
}

// policyError is a deliberate denial; its reason is safe to show the caller.
type policyError struct{ reason string }

func (e *policyError) Error() string { return e.reason }

func denied(format string, a ...any) error { return &policyError{fmt.Sprintf(format, a...)} }

// toolFailure is an unexpected error; only its category is shown to the caller.
type toolFailure struct {
	category string
	err      error
}

func (e *toolFailure) Error() string { return e.category + ": " + e.err.Error() }
func (e *toolFailure) Unwrap() error { return e.err }

func failed(category string, err error) error { return &toolFailure{category: category, err: err} }

type textContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolResult struct {
	Content []textContent `json:"content"`
	IsError bool          `json:"isError"`
}

func textResult(text string, isError bool) toolResult {
	return toolResult{Content: []textContent{{Type: "text", Text: text}}, IsError: isError}
}

func (s *server) callTool(ctx context.Context, c caller, req rpcRequest) *rpcResponse {
	var params struct {
		Name      json.RawMessage `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if len(req.params) > 0 && !bytes.Equal(req.params, []byte("null")) {
		if err := json.Unmarshal(req.params, &params); err != nil {
			return rpcFailure(req.id, codeInvalidParams, "Invalid params: params must be an object")
		}
	}
	var name string
	if json.Unmarshal(params.Name, &name) != nil {
		name = string(params.Name)
	}
	var args any = map[string]any{}
	if len(params.Arguments) > 0 && !bytes.Equal(params.Arguments, []byte("null")) {
		var err error
		if args, err = jsonschema.UnmarshalJSON(bytes.NewReader(params.Arguments)); err != nil {
			return rpcFailure(req.id, codeInvalidParams, "Invalid params: arguments are not valid JSON")
		}
	}

	logCall := func(decision string, attrs ...any) {
		attrs = append([]any{"decision", decision}, attrs...)
		attrs = append(attrs, "trace_id", c.traceID, "sub", c.subject, "actor_chain", c.actorChain,
			"jti", c.jti, "tool", name, "arguments", args)
		s.log.Info("mcp.tool_call", attrs...)
	}

	t := s.tools.lookup(name)
	if t == nil {
		logCall("deny", "reason", "unknown_tool")
		return rpcFailure(req.id, codeInvalidParams, "Unknown tool: "+name)
	}

	if err := t.schema.Validate(args); err != nil {
		msgs := schemaMessages(err, maxSchemaMessages)
		logCall("deny", "reason", "schema_violation", "details", msgs)
		return rpcFailure(req.id, codeInvalidParams, "Invalid params: "+strings.Join(msgs, "; "))
	}

	if !c.hasScope(t.scope) {
		logCall("deny", "reason", "missing_scope:"+t.scope)
		return rpcResult(req.id, textResult("Access denied: token lacks scope "+t.scope, true))
	}

	text, err := t.run(ctx, c, args.(map[string]any))
	if err != nil {
		if pe, ok := errors.AsType[*policyError](err); ok {
			logCall("deny", "reason", pe.reason)
			return rpcResult(req.id, textResult("Access denied by policy: "+pe.reason, true))
		}
		category := "internal error"
		if tf, ok := errors.AsType[*toolFailure](err); ok {
			category = tf.category
		}
		logCall("error", "reason", err.Error())
		return rpcResult(req.id, textResult("Tool failed: "+category, true))
	}

	logCall("allow", "bytes", len(text))
	return rpcResult(req.id, textResult(text, false))
}
