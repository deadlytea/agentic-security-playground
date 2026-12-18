// Command mcp-server serves sandboxed MCP tools to delegated (RFC 8693) callers, with 60-second Vault DB credentials.
package main

import (
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/deadlytea/agentic-security-playground/internal/audit"
	"github.com/deadlytea/agentic-security-playground/internal/env"
	"github.com/deadlytea/agentic-security-playground/internal/health"
	"github.com/deadlytea/agentic-security-playground/internal/web"
)

func main() {
	port := env.Get("PORT", "8001")
	health.RunIfRequested(port)

	if err := run(port); err != nil {
		fmt.Fprintln(os.Stderr, "mcp-server:", err)
		os.Exit(1)
	}
}

func run(port string) error {
	idpURL := env.Get("IDP_URL", "http://idp:8080")
	issuer := env.Get("IDP_ISSUER", idpURL)
	clientSecret := env.Require("MCP_CLIENT_SECRET")
	httpClient := &http.Client{Timeout: 15 * time.Second}

	files, err := openSandbox(env.Get("READABLE_ROOT", "/workspace/public"))
	if err != nil {
		return err
	}
	defer files.Close()

	log := audit.New("mcp-server")
	auth := newAuthenticator(
		newKeySet(idpURL+"/.well-known/jwks.json", httpClient),
		issuer,
		env.List("ALLOWED_ACTORS", "agent:research-assistant"),
	)
	inv := &inventory{
		idp: &idpClient{
			baseURL:      idpURL,
			clientID:     env.Get("MCP_CLIENT_ID", "svc:mcp-server"),
			clientSecret: clientSecret,
			http:         httpClient,
		},
		vault: &vaultClient{
			addr:      env.Get("VAULT_ADDR", "http://vault:8200"),
			role:      env.Get("VAULT_JWT_ROLE", "mcp-inventory"),
			credsPath: env.Get("VAULT_CREDS_PATH", "database/creds/inventory-readonly"),
			http:      httpClient,
		},
		store: pgStore{host: env.Get("DB_HOST", "postgres"), database: env.Get("DB_NAME", "appdb")},
		log:   log,
	}

	srv := newServer(log, auth, newToolbox(files, inv))
	fmt.Fprintf(os.Stderr, "mcp-server listening on :%s issuer=%s\n", port, issuer)
	return web.Serve(":"+port, srv.routes())
}
