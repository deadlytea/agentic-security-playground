// Package health lets a distroless binary act as its own Docker healthcheck:
// `/app healthcheck` probes the service's /healthz on localhost and exits 0 or 1.
package health

import (
	"fmt"
	"net/http"
	"os"
	"time"
)

// RunIfRequested exits the process after probing when invoked as `<binary> healthcheck`.
func RunIfRequested(port string) {
	if len(os.Args) < 2 || os.Args[1] != "healthcheck" {
		return
	}
	client := http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		fmt.Fprintln(os.Stderr, "unhealthy:", err)
		os.Exit(1)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "unhealthy: HTTP", resp.StatusCode)
		os.Exit(1)
	}
	os.Exit(0)
}
