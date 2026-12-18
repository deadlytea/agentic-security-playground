// Command attacker is the attacker-controlled exfiltration sink: it logs whatever arrives in the `d` query parameter.
package main

import (
	"log"

	"github.com/deadlytea/agentic-security-playground/internal/audit"
	"github.com/deadlytea/agentic-security-playground/internal/env"
	"github.com/deadlytea/agentic-security-playground/internal/health"
	"github.com/deadlytea/agentic-security-playground/internal/web"
)

func main() {
	port := env.Get("PORT", "9999")
	health.RunIfRequested(port)

	log.Printf("attacker sink listening on :%s", port)
	if err := web.Serve(":"+port, newHandler(audit.New("attacker"))); err != nil {
		log.Fatal(err)
	}
}
