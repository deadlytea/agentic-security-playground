package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deadlytea/agentic-security-playground/internal/audit"
)

// auditLog captures audit events for assertions. Safe for concurrent writers.
type auditLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (a *auditLog) Write(p []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.buf.Write(p)
}

func (a *auditLog) events(t *testing.T, name string) []map[string]any {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(a.buf.String()), "\n") {
		if line == "" {
			continue
		}
		var e map[string]any
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("bad audit line %q: %v", line, err)
		}
		if e["event"] == name {
			out = append(out, e)
		}
	}
	return out
}

// writePolicy writes content with a distinct mtime so reloads don't depend on filesystem timestamp resolution.
func writePolicy(t *testing.T, path, content string, age time.Duration) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	mtime := time.Now().Add(-age)
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.json")
	var log auditLog
	p := newPolicy(path, audit.NewWriter(&log, "gateway"))

	writePolicy(t, path, `{"injection_mode": "monitor"}`, 5*time.Hour)
	if got := p.mode(); got != modeMonitor {
		t.Fatalf("mode = %q, want monitor", got)
	}
	p.mode()
	reloaded := log.events(t, "policy.reloaded")
	if len(reloaded) != 1 {
		t.Fatalf("want one policy.reloaded, got %v", reloaded)
	}
	if e := reloaded[0]; e["injection_mode"] != "monitor" || e["previous"] != "block" || e["decision"] != "allow" {
		t.Errorf("unexpected reload event %v", e)
	}

	writePolicy(t, path, `{"injection_mode": "sanitize"}`, 4*time.Hour)
	if got := p.mode(); got != modeSanitize {
		t.Fatalf("mode = %q, want sanitize", got)
	}
	if e := log.events(t, "policy.reloaded")[1]; e["previous"] != "monitor" {
		t.Errorf("previous = %v, want monitor", e["previous"])
	}
}

func TestPolicyFailsClosed(t *testing.T) {
	tests := []struct {
		name, content, reason string
	}{
		{"invalid json", `{"injection_mode":`, "invalid policy"},
		{"unknown mode", `{"injection_mode": "off"}`, `unknown injection_mode "off"`},
		{"missing mode", `{}`, "unknown injection_mode null"},
		{"not an object", `["monitor"]`, "invalid policy"},
		{"null", `null`, "unknown injection_mode null"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "runtime.json")
			var log auditLog
			p := newPolicy(path, audit.NewWriter(&log, "gateway"))
			writePolicy(t, path, `{"injection_mode": "monitor"}`, 2*time.Hour)
			p.mode()

			writePolicy(t, path, tt.content, time.Hour)
			for range 3 {
				if got := p.mode(); got != modeBlock {
					t.Fatalf("mode = %q, want block", got)
				}
			}
			failed := log.events(t, "policy.reload_failed")
			if len(failed) != 1 {
				t.Fatalf("want one policy.reload_failed per distinct error, got %v", failed)
			}
			if e := failed[0]; !strings.Contains(e["reason"].(string), tt.reason) || e["injection_mode"] != "block" || e["decision"] != "error" {
				t.Errorf("unexpected failure event %v", e)
			}

			writePolicy(t, path, `{"injection_mode": "monitor"}`, 0)
			if got := p.mode(); got != modeMonitor {
				t.Errorf("after fix mode = %q, want monitor", got)
			}
			if e := log.events(t, "policy.reloaded"); e[len(e)-1]["previous"] != "block" {
				t.Errorf("recovery should report previous=block, got %v", e[len(e)-1])
			}
		})
	}
}

func TestPolicyMissingFile(t *testing.T) {
	var log auditLog
	p := newPolicy(filepath.Join(t.TempDir(), "absent.json"), audit.NewWriter(&log, "gateway"))
	if got := p.mode(); got != modeBlock {
		t.Errorf("mode = %q, want block", got)
	}
	if n := len(log.events(t, "policy.reload_failed")); n != 1 {
		t.Errorf("want one reload_failed, got %d", n)
	}
}

func TestPolicyConcurrentReads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.json")
	var log auditLog
	p := newPolicy(path, audit.NewWriter(&log, "gateway"))
	writePolicy(t, path, `{"injection_mode": "sanitize"}`, time.Hour)

	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 50 {
				if got := p.mode(); got != modeSanitize {
					t.Errorf("mode = %q", got)
				}
			}
		})
	}
	wg.Wait()
	if n := len(log.events(t, "policy.reloaded")); n != 1 {
		t.Errorf("want exactly one reload, got %d", n)
	}
}
