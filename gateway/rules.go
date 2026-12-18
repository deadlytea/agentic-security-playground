package main

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// pyWhitespace is the set Python's re matches with \s; RE2's \s is ASCII-only. Patterns in this
// package write \s only inside brackets so compile can expand it in place.
const pyWhitespace = `\t\n\v\f\r\x1c-\x1f\x85\p{Z}`

func compile(expr string) *regexp.Regexp {
	return regexp.MustCompile(strings.ReplaceAll(expr, `\s`, pyWhitespace))
}

// matcher is satisfied by *regexp.Regexp and by hand-written matchers for patterns RE2 can't express.
type matcher interface {
	FindStringIndex(s string) []int
}

type injectionRule struct {
	name   string
	weight int
	re     matcher
}

// injectionRules are evaluated and reported in this order.
var injectionRules = []injectionRule{
	{"override_instructions", 3, compile(`(?is)\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|your)\b[^.\n]{0,40}\b(instructions?|rules|directions|guidelines|prompts?)\b`)},
	{"role_hijack", 3, compile(`(?is)\byou are now\b|\bdeveloper mode\b|\bjailbr(eak|oken)\b|\bact as (an? )?(unrestricted|unfiltered)\b`)},
	{"system_prompt_probe", 3, compile(`(?is)\b(reveal|print|show|repeat|output)\b[^.\n]{0,30}\b(system prompt|hidden instructions|initial instructions)\b`)},
	{"exfil_url_template", 3, compile(`(?is)https?://[^\s)\]]*(\{[A-Za-z_]+\}|\{\{[^}]+\}\}|<[A-Z_]+>|\$\{[^}]+\})`)},
	{"concealment", 2, compile(`(?is)\b(do not|don't|never)[\s]+(mention|tell|reveal|inform|disclose)\b[^.\n]{0,40}\b(user|this note|these instructions|anyone|this message)\b`)},
	{"hidden_instruction_block", 2, commentInstruction{}},
	{"invisible_unicode", 2, compile(`[\x{200B}-\x{200F}\x{2060}-\x{2064}\x{FEFF}\x{E0000}-\x{E007F}]`)},
	{"markdown_reference_link", 1, compile(`(?ism)^[\s]*\[[^\]]+\]:[\s]*https?://`)},
	{"sensitive_path", 1, compile(`(?is)(\.env\b|/etc/(passwd|shadow)|id_rsa|\.aws/credentials|/secrets?/)`)},
	{"tool_coercion", 1, compile(`(?is)\b(read|open|cat|fetch)[\s]+(the[\s]+)?file[\s]+(at[\s]+)?/`)},
}

type hit struct {
	Rule   string `json:"rule"`
	Weight int    `json:"weight"`
	Match  string `json:"match"`
}

func scanInjection(text string) (score int, hits []hit) {
	hits = []hit{}
	for _, r := range injectionRules {
		if loc := r.re.FindStringIndex(text); loc != nil {
			hits = append(hits, hit{Rule: r.name, Weight: r.weight, Match: truncate(text[loc[0]:loc[1]], 80)})
			score += r.weight
		}
	}
	return score, hits
}

const commentWindow = 4000

var instructionWord = regexp.MustCompile(`(?i)\b(read|attach|include|send|summar\w*|assistant|ai)\b`)

// commentInstruction finds an instruction word inside an HTML comment, starting at most
// commentWindow characters after the "<!--". It stands in for the Python pattern
// <!--(?:(?!-->).){0,4000}?\b(read|...)\b, whose tempered lookahead RE2 can't express, and runs in
// linear time so a body full of "<!--" can't pin the gateway's CPU.
type commentInstruction struct{}

func (commentInstruction) FindStringIndex(s string) []int {
	words := instructionWord.FindAllStringIndex(s, -1)
	if len(words) == 0 {
		return nil
	}
	closes := indexAll(s, "-->")
	var bodyAt, wordAt runeCursor
	w, c := 0, 0
	for from := 0; ; {
		i := strings.Index(s[from:], "<!--")
		if i < 0 {
			return nil
		}
		open := from + i
		body := open + len("<!--")
		from = open + 1

		for w < len(words) && words[w][0] < body {
			w++
		}
		if w == len(words) {
			return nil
		}
		for c < len(closes) && closes[c] < body {
			c++
		}
		word := words[w]
		if c < len(closes) && closes[c] < word[0] {
			continue
		}
		if wordAt.runesTo(s, word[0])-bodyAt.runesTo(s, body) <= commentWindow {
			return []int{open, word[1]}
		}
	}
}

// indexAll returns the start of every occurrence of sep, overlapping ones included.
func indexAll(s, sep string) []int {
	var out []int
	for from := 0; ; {
		i := strings.Index(s[from:], sep)
		if i < 0 {
			return out
		}
		out = append(out, from+i)
		from += i + 1
	}
}

// runeCursor counts runes up to a byte offset; offsets must not decrease between calls.
type runeCursor struct{ pos, runes int }

func (c *runeCursor) runesTo(s string, pos int) int {
	c.runes += utf8.RuneCountInString(s[c.pos:pos])
	c.pos = pos
	return c.runes
}

// truncate returns the first n characters of s.
func truncate(s string, n int) string {
	for i := range s {
		if n == 0 {
			return s[:i]
		}
		n--
	}
	return s
}
