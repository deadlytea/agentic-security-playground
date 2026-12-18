package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"github.com/deadlytea/agentic-security-playground/internal/web"
)

const (
	protocolVersion = "2025-06-18"
	maxBodyBytes    = 1 << 20

	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
)

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func rpcResult(id json.RawMessage, result any) *rpcResponse {
	return &rpcResponse{JSONRPC: "2.0", ID: id, Result: result}
}

func rpcFailure(id json.RawMessage, code int, message string) *rpcResponse {
	return &rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: message}}
}

// rpcRequest keeps id as raw JSON so numbers and strings round-trip byte for byte.
type rpcRequest struct {
	id     json.RawMessage
	hasID  bool
	method string
	params json.RawMessage
}

// parseRequest returns either a request or the JSON-RPC error response to send.
func parseRequest(raw []byte) (rpcRequest, *rpcResponse) {
	var msg map[string]json.RawMessage
	if err := json.Unmarshal(raw, &msg); err != nil || msg == nil {
		if !json.Valid(raw) {
			return rpcRequest{}, rpcFailure(nil, codeParseError, "Parse error")
		}
		return rpcRequest{}, rpcFailure(nil, codeInvalidRequest, "Invalid Request")
	}
	id, hasID := msg["id"]
	var version, method string
	if json.Unmarshal(msg["jsonrpc"], &version) != nil || version != "2.0" ||
		json.Unmarshal(msg["method"], &method) != nil || bytes.Equal(msg["method"], []byte("null")) {
		return rpcRequest{}, rpcFailure(id, codeInvalidRequest, "Invalid Request")
	}
	return rpcRequest{id: id, hasID: hasID, method: method, params: msg["params"]}, nil
}

type server struct {
	log   *slog.Logger
	auth  *authenticator
	tools *toolbox
}

func newServer(log *slog.Logger, auth *authenticator, tools *toolbox) *server {
	return &server{log: log, auth: auth, tools: tools}
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", web.Healthz)
	mux.HandleFunc("POST /mcp", s.handleMCP)
	return mux
}

func (s *server) handleMCP(w http.ResponseWriter, r *http.Request) {
	traceID := r.Header.Get("X-Trace-Id")
	if traceID == "" {
		traceID = newTraceID()
	}

	c, err := s.auth.authenticate(r.Context(), r.Header.Get("Authorization"))
	if err != nil {
		ae, ok := errors.AsType[*authError](err)
		if !ok {
			ae = &authError{http.StatusUnauthorized, "invalid_token", "token rejected"}
		}
		s.log.Info("mcp.auth", "decision", "deny", "reason", ae.description, "trace_id", traceID)
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="mcp", error="%s"`, ae.code))
		web.WriteJSON(w, ae.status, map[string]string{"error": ae.code, "error_description": ae.description})
		return
	}
	c.traceID = traceID

	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			web.WriteJSON(w, http.StatusRequestEntityTooLarge, rpcFailure(nil, codeInvalidRequest, "Invalid Request"))
			return
		}
		web.WriteJSON(w, http.StatusBadRequest, rpcFailure(nil, codeParseError, "Parse error"))
		return
	}

	resp := s.dispatch(r.Context(), c, raw)
	if resp == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	web.WriteJSON(w, http.StatusOK, resp)
}

// dispatch handles one JSON-RPC message; a nil response means it was a notification.
func (s *server) dispatch(ctx context.Context, c caller, raw []byte) *rpcResponse {
	req, failure := parseRequest(raw)
	if failure != nil {
		return failure
	}
	if !req.hasID {
		return nil
	}
	switch req.method {
	case "initialize":
		s.log.Info("mcp.session", "decision", "allow", "trace_id", c.traceID, "sub", c.subject,
			"actor_chain", c.actorChain, "scope", c.scope)
		return rpcResult(req.id, map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "workshop-fs-mcp", "version": "1.0.0"},
		})
	case "ping":
		return rpcResult(req.id, struct{}{})
	case "tools/list":
		return rpcResult(req.id, map[string]any{"tools": s.tools.list()})
	case "tools/call":
		return s.callTool(ctx, c, req)
	}
	return rpcFailure(req.id, codeMethodNotFound, "Method not found: "+req.method)
}

func newTraceID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
