package audit

import (
	"bytes"
	"encoding/json"
	"regexp"
	"testing"
)

func TestRecordShape(t *testing.T) {
	var buf bytes.Buffer
	NewWriter(&buf, "idp").Info("token.issued", "decision", "allow", "act", map[string]any{"sub": "agent:x"})

	var got map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("not JSON: %v: %s", err, buf.String())
	}
	if got["event"] != "token.issued" || got["service"] != "idp" || got["audit"] != true || got["decision"] != "allow" {
		t.Fatalf("unexpected record: %v", got)
	}
	if _, ok := got["level"]; ok {
		t.Fatalf("level should be dropped: %v", got)
	}
	if _, ok := got["msg"]; ok {
		t.Fatalf("msg should be renamed to event: %v", got)
	}
	if act, _ := got["act"].(map[string]any); act["sub"] != "agent:x" {
		t.Fatalf("nested value not preserved: %v", got["act"])
	}
	if ts, _ := got["ts"].(string); !regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$`).MatchString(ts) {
		t.Fatalf("bad ts %q", ts)
	}
}
