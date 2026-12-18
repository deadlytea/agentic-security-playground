package main

import (
	"maps"
	"regexp"
	"slices"
	"strings"
)

type secretRule struct {
	name string
	re   *regexp.Regexp
}

// secretRules are applied in order, each to the output of the previous one.
var secretRules = []secretRule{
	{"private_key", compile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)},
	{"aws_access_key_id", compile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"aws_secret_access_key", compile(`(?i)aws_secret_access_key[\s]*[=:][\s]*[A-Za-z0-9/+=]{40}`)},
	{"jwt", compile(`\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}`)},
	{"vault_token", compile(`\bhv[sbr]\.[\w-]{20,}`)},
	{"anthropic_key", compile(`\bsk-ant-[\w-]{20,}`)},
	{"github_token", compile(`\bgh[pousr]_[A-Za-z0-9]{36}\b`)},
	{"connection_string", compile(`\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:@/]+:[^\s@/]+@[^\s]+`)},
	{"credential_assignment", compile(`(?i)\b(?:password|passwd|secret|api[_-]?key|token)[\s]*[=:][\s]*['"]?[^\s'"]{8,}`)},
}

// urlRE spans everything a client could fetch, not just the conventional URL characters: stopping
// at ' or ( let "http://allowed.example'@attacker.example/" pass as the allowed host.
var urlRE = compile(`(?i)https?://[^\s<>"]+`)

// scrubber removes secrets and non-allowlisted URLs from text, recording what it removed in order.
// It is per-request state and not safe for concurrent use.
type scrubber struct {
	allowed []string
	found   []string
}

func (s *scrubber) redactSecrets(text string) string {
	for _, r := range secretRules {
		text = r.re.ReplaceAllStringFunc(text, func(string) string {
			s.found = append(s.found, r.name)
			return "[REDACTED:" + r.name + "]"
		})
	}
	return text
}

func (s *scrubber) stripExternalURLs(text string) string {
	return urlRE.ReplaceAllStringFunc(text, func(match string) string {
		u, tail := splitUnbalancedParens(match)
		host, userinfo := hostOf(u)
		if !userinfo && s.allowedHost(host) {
			return match
		}
		s.found = append(s.found, "external_url:"+host)
		return "[external-url-removed]" + tail
	})
}

// splitUnbalancedParens keeps a markdown link's closing ")" out of the URL it wraps.
func splitUnbalancedParens(u string) (string, string) {
	end := len(u)
	for end > 0 && u[end-1] == ')' && strings.Count(u[:end], "(") < strings.Count(u[:end], ")") {
		end--
	}
	return u[:end], u[end:]
}

func (s *scrubber) allowedHost(host string) bool {
	for _, d := range s.allowed {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// scrub cleans every string inside a decoded JSON value, in place.
func (s *scrubber) scrub(v any) any {
	switch v := v.(type) {
	case string:
		return s.stripExternalURLs(s.redactSecrets(v))
	case []any:
		for i := range v {
			v[i] = s.scrub(v[i])
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			v[k] = s.scrub(v[k])
		}
	}
	return v
}

// hostOf returns the lowercased host of a URL matched by urlRE, and whether its authority carries
// userinfo or a backslash; clients disagree on how to parse those, so callers treat them as external.
func hostOf(u string) (host string, userinfo bool) {
	rest := u[strings.Index(u, "://")+len("://"):]
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	userinfo = strings.ContainsAny(rest, `@\`)
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[i+1:]
	}
	if i := strings.IndexByte(rest, ':'); i >= 0 {
		rest = rest[:i]
	}
	return strings.ToLower(rest), userinfo
}
