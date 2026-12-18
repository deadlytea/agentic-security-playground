// Command mock-llm is a deterministic, deliberately gullible stand-in for an LLM speaking the Messages API.
package main

import (
	"fmt"
	"os"

	"github.com/deadlytea/agentic-security-playground/internal/audit"
	"github.com/deadlytea/agentic-security-playground/internal/env"
	"github.com/deadlytea/agentic-security-playground/internal/health"
	"github.com/deadlytea/agentic-security-playground/internal/web"
)

func main() {
	port := env.Get("PORT", "9000")
	health.RunIfRequested(port)

	srv := &server{log: audit.New("mock-llm")}
	if err := web.Serve(":"+port, srv.routes()); err != nil {
		fmt.Fprintln(os.Stderr, "mock-llm:", err)
		os.Exit(1)
	}
}
