// Command gateway screens Messages API traffic between agents and the model for injection, secrets and exfil URLs.
package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/deadlytea/agentic-security-playground/internal/audit"
	"github.com/deadlytea/agentic-security-playground/internal/env"
	"github.com/deadlytea/agentic-security-playground/internal/health"
	"github.com/deadlytea/agentic-security-playground/internal/web"
)

func main() {
	port := env.Get("PORT", "8000")
	health.RunIfRequested(port)

	cfg, err := configFromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, "gateway:", err)
		os.Exit(1)
	}
	if err := web.Serve(":"+port, newGateway(cfg, audit.New("gateway")).routes()); err != nil {
		fmt.Fprintln(os.Stderr, "gateway:", err)
		os.Exit(1)
	}
}

func configFromEnv() (config, error) {
	threshold, err := strconv.Atoi(strings.TrimSpace(env.Get("INJECTION_THRESHOLD", "3")))
	if err != nil {
		return config{}, fmt.Errorf("INJECTION_THRESHOLD: %w", err)
	}
	cfg := config{
		llmMode:    env.Get("LLM_MODE", "mock"),
		upstream:   env.Get("MOCK_LLM_URL", "http://mock-llm:9000"),
		apiKey:     os.Getenv("ANTHROPIC_API_KEY"),
		policyFile: env.Get("POLICY_FILE", "/policy/runtime.json"),
		threshold:  threshold,
	}
	if cfg.llmMode == "claude" {
		cfg.upstream = anthropicURL
	}
	for _, d := range env.List("ALLOWED_URL_DOMAINS", "") {
		cfg.allowedDomains = append(cfg.allowedDomains, strings.ToLower(d))
	}
	return cfg, nil
}
