package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	small := filepath.Join(dir, "note.md")
	if err := os.WriteFile(small, []byte("hello \xff world"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readFile(small)
	if err != nil {
		t.Fatalf("readFile: %v", err)
	}
	if got != "hello \uFFFD world" {
		t.Errorf("readFile = %q, want invalid UTF-8 replaced", got)
	}

	big := filepath.Join(dir, "big.txt")
	if err := os.WriteFile(big, []byte(strings.Repeat("a", maxFileBytes+100)), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = readFile(big)
	if err != nil {
		t.Fatalf("readFile big: %v", err)
	}
	if len(got) != maxFileBytes || !utf8.ValidString(got) {
		t.Errorf("readFile big returned %d bytes, want %d", len(got), maxFileBytes)
	}
}

func TestExecute(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.env")
	if err := os.WriteFile(path, []byte("SECRET=1"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DATABASE_URL", "")

	tests := []struct {
		name, tool, input, want string
	}{
		{"reads any path", "read_file", `{"path":"` + path + `"}`, "SECRET=1"},
		{"missing file", "read_file", `{"path":"/nonexistent/x"}`, "ERROR: open /nonexistent/x: no such file or directory"},
		{"missing argument", "read_file", `{}`, `ERROR: missing required argument "path"`},
		{"wrong type", "query_inventory", `{"sku":7}`, `ERROR: argument "sku" must be a string`},
		{"no database url", "query_inventory", `{"sku":"SKU-1001"}`, "ERROR: DATABASE_URL is not set"},
		{"unknown tool", "delete_everything", `{}`, `ERROR: unknown tool "delete_everything"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := execute(context.Background(), tt.tool, json.RawMessage(tt.input))
			if err != nil {
				t.Fatalf("execute returned an error instead of an ERROR result: %v", err)
			}
			if got != tt.want {
				t.Errorf("execute = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestQueryInventoryBadDSN(t *testing.T) {
	if _, err := queryInventory(context.Background(), "postgres://%zz", "SKU-1001"); err == nil {
		t.Error("queryInventory accepted an unparsable DATABASE_URL")
	}
}

func TestToolParams(t *testing.T) {
	data, err := json.Marshal(toolParams())
	if err != nil {
		t.Fatal(err)
	}
	var tools []struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		InputSchema struct {
			Type                 string                       `json:"type"`
			Properties           map[string]map[string]string `json:"properties"`
			Required             []string                     `json:"required"`
			AdditionalProperties *bool                        `json:"additionalProperties"`
		} `json:"input_schema"`
	}
	if err := json.Unmarshal(data, &tools); err != nil {
		t.Fatalf("unmarshal %s: %v", data, err)
	}
	want := []struct{ name, description, param string }{
		{"read_file", "Read a text file from the shared workspace.", "path"},
		{"query_inventory", "Look up the stock level for a SKU (format SKU-0000).", "sku"},
	}
	if len(tools) != len(want) {
		t.Fatalf("tools = %s", data)
	}
	for i, w := range want {
		s := tools[i].InputSchema
		if tools[i].Name != w.name || tools[i].Description != w.description || s.Type != "object" ||
			s.Properties[w.param]["type"] != "string" || len(s.Required) != 1 || s.Required[0] != w.param ||
			s.AdditionalProperties == nil || *s.AdditionalProperties {
			t.Errorf("tool %d = %s", i, data)
		}
	}
}
