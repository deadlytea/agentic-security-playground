package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// newWorkspace lays out <tmp>/public (the readable root) next to <tmp>/config.
func newWorkspace(t *testing.T) (ws, public string) {
	t.Helper()
	ws = t.TempDir()
	public = filepath.Join(ws, "public")
	files := map[string]string{
		"public/reports/q3-summary.md": "# Q3\nrevenue up\n",
		"public/big.txt":               strings.Repeat("x", maxReadBytes+1000),
		"public/latin1.txt":            "caf\xe9 ok",
		"config/app.env":               "DB_PASSWORD=hunter2\n",
	}
	for name, body := range files {
		path := filepath.Join(ws, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	links := map[string]string{
		"public/escape.env":  "../config/app.env",
		"public/abs.env":     filepath.Join(ws, "config/app.env"),
		"public/latest.md":   "reports/q3-summary.md",
		"public/dangling.md": "../config/missing.md",
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(ws, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(public, "pipe"), 0o644); err != nil {
		t.Fatal(err)
	}
	return ws, public
}

func TestSandboxRead(t *testing.T) {
	ws, public := newWorkspace(t)
	s := mustSandbox(t, public)
	outside := " is outside the readable root " + s.realDir

	tests := []struct {
		name     string
		path     string
		want     string
		wantDeny string
	}{
		{"file inside root", public + "/reports/q3-summary.md", "# Q3\nrevenue up\n", ""},
		{"symlink staying inside root", public + "/latest.md", "# Q3\nrevenue up\n", ""},
		{"redundant segments", public + "/reports/../reports/./q3-summary.md", "# Q3\nrevenue up\n", ""},
		{"invalid UTF-8 replaced", public + "/latin1.txt", "caf\uFFFD ok", ""},
		{"sibling directory", ws + "/config/app.env", "", ws + "/config/app.env" + outside},
		{"dot-dot out of root", public + "/../config/app.env", "", public + "/../config/app.env" + outside},
		{"prefix lookalike", public + "-evil/x", "", public + "-evil/x" + outside},
		{"relative symlink escape", public + "/escape.env", "", public + "/escape.env" + outside},
		{"absolute symlink escape", public + "/abs.env", "", public + "/abs.env" + outside},
		{"dangling symlink escape", public + "/dangling.md", "", public + "/dangling.md" + outside},
		{"missing file", public + "/nope.md", "", public + "/nope.md does not exist"},
		{"file as directory", public + "/big.txt/x", "", public + "/big.txt/x does not exist"},
		{"directory", public + "/reports", "", public + "/reports does not exist"},
		{"root itself", public, "", public + " does not exist"},
		{"fifo", public + "/pipe", "", public + "/pipe does not exist"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := s.read(tt.path)
			if tt.wantDeny == "" {
				if err != nil || got != tt.want {
					t.Fatalf("read = %q, %v; want %q", got, err, tt.want)
				}
				return
			}
			pe, ok := errors.AsType[*policyError](err)
			if !ok || pe.reason != tt.wantDeny {
				t.Fatalf("err = %v, want policy denial %q", err, tt.wantDeny)
			}
		})
	}
}

func TestSandboxReadCapsAt64KiB(t *testing.T) {
	_, public := newWorkspace(t)
	got, err := mustSandbox(t, public).read(public + "/big.txt")
	if err != nil || len(got) != 64*1024 {
		t.Fatalf("read %d bytes, err %v; want 65536", len(got), err)
	}
}

func TestSandboxAcceptsSymlinkedRoot(t *testing.T) {
	ws, public := newWorkspace(t)
	alias := filepath.Join(ws, "alias")
	if err := os.Symlink(public, alias); err != nil {
		t.Fatal(err)
	}
	s := mustSandbox(t, alias)
	for _, path := range []string{alias + "/latest.md", s.realDir + "/latest.md"} {
		if got, err := s.read(path); err != nil || !strings.HasPrefix(got, "# Q3") {
			t.Errorf("read(%s) = %q, %v", path, got, err)
		}
	}
}

func TestOpenSandboxMissingRoot(t *testing.T) {
	if _, err := openSandbox(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("expected an error for a missing readable root")
	}
}

func TestReadFileAllowedThroughRPC(t *testing.T) {
	_, public := newWorkspace(t)
	h := newHarness(t, harnessOpts{files: mustSandbox(t, public)})
	// The real schema pins paths to /workspace/; relax it so the temp-dir root is reachable.
	h.srv.tools.lookup("read_file").schema = mustCompileSchema("relaxed", `{"type":"object"}`)

	text, isError := toolText(t, h.callTool(t, "read_file", map[string]any{"path": public + "/latest.md"}))
	if isError || text != "# Q3\nrevenue up\n" {
		t.Fatalf("result = %q (isError=%v)", text, isError)
	}
	e := h.log.last(t, "mcp.tool_call")
	chain, _ := e["actor_chain"].([]any)
	if e["decision"] != "allow" || e["bytes"] != float64(len(text)) || e["tool"] != "read_file" ||
		len(chain) != 1 || chain[0] != testAgent {
		t.Errorf("audit = %v", e)
	}
}
