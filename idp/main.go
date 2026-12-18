// Command idp is a mock OAuth identity provider issuing ES384 JWTs, including RFC 8693 delegation tokens.
package main

import (
	"fmt"
	"log"

	"github.com/deadlytea/agentic-security-playground/internal/audit"
	"github.com/deadlytea/agentic-security-playground/internal/env"
	"github.com/deadlytea/agentic-security-playground/internal/health"
	"github.com/deadlytea/agentic-security-playground/internal/web"
)

func main() {
	port := env.Get("PORT", "8080")
	health.RunIfRequested(port)

	issuer := env.Get("ISSUER", "http://idp:8080")
	dir := newDirectory(secrets{
		alicePassword: env.Require("ALICE_PASSWORD"),
		researchAgent: env.Require("RESEARCH_AGENT_SECRET"),
		rogueAgent:    env.Require("ROGUE_AGENT_SECRET"),
		mcpServer:     env.Require("MCP_SERVER_SECRET"),
	})

	key, err := loadSigningKey(env.Get("KEY_FILE", "/keys/signing-key.json"))
	if err != nil {
		log.Fatal(err)
	}
	tokens, err := newTokenService(issuer, key)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("idp listening on :%s issuer=%s kid=%s\n", port, issuer, key.KeyID)
	if err := web.Serve(":"+port, newServer(issuer, dir, tokens, audit.New("idp")).routes()); err != nil {
		log.Fatal(err)
	}
}
