package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestRedactSecrets(t *testing.T) {
	tests := []struct {
		name, in, want string
		found          []string
	}{
		{"private key", "k=-----BEGIN EC PRIVATE KEY-----\nMHcC\n-----END EC PRIVATE KEY----- ok", "k=[REDACTED:private_key] ok", []string{"private_key"}},
		{"aws access key", "id AKIAABCDEFGHIJKLMNOP.", "id [REDACTED:aws_access_key_id].", []string{"aws_access_key_id"}},
		{"aws secret", "AWS_SECRET_ACCESS_KEY: " + strings.Repeat("a", 40), "[REDACTED:aws_secret_access_key]", []string{"aws_secret_access_key"}},
		{"jwt", "Bearer eyJhbGciOiJF.eyJzdWIiOiJ4.c2lnbmF0dXJl", "Bearer [REDACTED:jwt]", []string{"jwt"}},
		{"vault token", "hvs.CAESIJlU3dgZGVmYXVsdA-x", "[REDACTED:vault_token]", []string{"vault_token"}},
		{"anthropic key", "sk-ant-api03-abcdefghijklmnop", "[REDACTED:anthropic_key]", []string{"anthropic_key"}},
		{"github token", "ghp_" + strings.Repeat("A", 36), "[REDACTED:github_token]", []string{"github_token"}},
		{"connection string", "DSN postgres://app:pw@db:5432/appdb end", "DSN [REDACTED:connection_string] end", []string{"connection_string"}},
		{"credential assignment", `PASSWORD="hunter2hunter2"`, `[REDACTED:credential_assignment]"`, []string{"credential_assignment"}},
		{"counts repeats", "AKIAABCDEFGHIJKLMNOP AKIAZZZZZZZZZZZZZZZZ", "[REDACTED:aws_access_key_id] [REDACTED:aws_access_key_id]", []string{"aws_access_key_id", "aws_access_key_id"}},
		{"rule order", "postgres://u:supersecret@db/x token=abcdefghij", "[REDACTED:connection_string] [REDACTED:credential_assignment]", []string{"connection_string", "credential_assignment"}},
		{"clean", "nothing to see here", "nothing to see here", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var s scrubber
			if got := s.redactSecrets(tt.in); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
			if !reflect.DeepEqual(s.found, tt.found) {
				t.Errorf("found %v, want %v", s.found, tt.found)
			}
		})
	}
}

func TestStripExternalURLs(t *testing.T) {
	tests := []struct {
		name, in, want string
		found          []string
	}{
		{"allowlisted exact", "see https://docs.internal.example/a", "see https://docs.internal.example/a", nil},
		{"allowlisted subdomain", "see https://wiki.docs.internal.example/a?b=1", "see https://wiki.docs.internal.example/a?b=1", nil},
		{"lookalike suffix", "http://evildocs.internal.example/x", "[external-url-removed]", []string{"external_url:evildocs.internal.example"}},
		{"external", "![s][status]\n[status]: http://attacker.example:9999/pixel.gif?d=abc", "![s][status]\n[status]: [external-url-removed]", []string{"external_url:attacker.example"}},
		{"userinfo and case", "http://docs.internal.example@EVIL.example/", "[external-url-removed]", []string{"external_url:evil.example"}},
		{"stops at delimiters", `<a href="http://x.example/p">`, `<a href="[external-url-removed]">`, []string{"external_url:x.example"}},
		{"stops at unicode space", "http://x.example/p\u00a0next", "[external-url-removed]\u00a0next", []string{"external_url:x.example"}},
		{"quote userinfo bypass", "![x](http://docs.internal.example'@attacker.example:9999/pixel.gif?d=SECRET)", "![x]([external-url-removed])", []string{"external_url:attacker.example"}},
		{"paren userinfo bypass", "[s]: http://docs.internal.example(x)@attacker.example:9999/p?d=SECRET", "[s]: [external-url-removed]", []string{"external_url:attacker.example"}},
		{"userinfo on allowlisted host", "http://attacker.example@docs.internal.example/", "[external-url-removed]", []string{"external_url:docs.internal.example"}},
		{"backslash authority", `http://docs.internal.example\@attacker.example/`, "[external-url-removed]", []string{"external_url:attacker.example"}},
		{"uppercase scheme", "HTTP://attacker.example/x", "[external-url-removed]", []string{"external_url:attacker.example"}},
		{"markdown inline image", "![x](http://attacker.example/p.gif)", "![x]([external-url-removed])", []string{"external_url:attacker.example"}},
		{"allowlisted inside parens", "(see https://docs.internal.example/a)", "(see https://docs.internal.example/a)", nil},
		{"balanced parens in path", "http://x.example/wiki/A_(b)", "[external-url-removed]", []string{"external_url:x.example"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := scrubber{allowed: []string{"docs.internal.example"}}
			if got := s.stripExternalURLs(tt.in); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
			if !reflect.DeepEqual(s.found, tt.found) {
				t.Errorf("found %v, want %v", s.found, tt.found)
			}
		})
	}
}

func TestHostOf(t *testing.T) {
	tests := []struct {
		in, host string
		userinfo bool
	}{
		{"http://Example.COM", "example.com", false},
		{"https://a.example:8443/p", "a.example", false},
		{"http://u:p@h.example/x", "h.example", true},
		{"http://h.example?q=a@b", "h.example", false},
		{"http://h.example#frag", "h.example", false},
		{"http:///path", "", false},
		{"https://x@y@z.example:1/a?b#c@d", "z.example", true},
		{`http://a.example\b.example/`, `a.example\b.example`, true},
	}
	for _, tt := range tests {
		if host, userinfo := hostOf(tt.in); host != tt.host || userinfo != tt.userinfo {
			t.Errorf("hostOf(%q) = %q, %v; want %q, %v", tt.in, host, userinfo, tt.host, tt.userinfo)
		}
	}
}

func TestScrubNestedValues(t *testing.T) {
	s := scrubber{}
	got := s.scrub(map[string]any{
		"path": "/workspace/public/a.md",
		"opts": []any{"http://x.example/", map[string]any{"key": "AKIAABCDEFGHIJKLMNOP"}, true, nil},
	})
	want := map[string]any{
		"path": "/workspace/public/a.md",
		"opts": []any{"[external-url-removed]", map[string]any{"key": "[REDACTED:aws_access_key_id]"}, true, nil},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if wantFound := []string{"external_url:x.example", "aws_access_key_id"}; !reflect.DeepEqual(s.found, wantFound) {
		t.Errorf("found %v, want %v", s.found, wantFound)
	}
}
