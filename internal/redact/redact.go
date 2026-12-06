// Package redact cleans text before it is shown or sent anywhere: it masks
// likely secrets and removes control characters.
//
// Secret detection is best effort. It catches the common shapes (passwords in
// key=value pairs, tokens with well-known prefixes, private keys, credentials
// in URLs) but it cannot know about every secret. Treat it as a safety net,
// not a guarantee.
package redact

import (
	"regexp"
	"strings"
)

type rule struct {
	re   *regexp.Regexp
	repl func(sub []string) string // sub[0] is the whole match, then the groups
}

func fixed(text string) func([]string) string {
	return func([]string) string { return text }
}

func alreadyRedacted(s string) bool {
	return strings.HasPrefix(strings.Trim(s, `"'`), "[REDACTED")
}

// Order matters: specific shapes first, the broad key=value rule last.
var rules = []rule{
	{ // private keys, also when the text was cut before the END line
		re:   regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)`),
		repl: fixed("[REDACTED PRIVATE KEY]"),
	},
	{ // long base64 lines: the body of a key whose BEGIN line was cut off
		re:   regexp.MustCompile(`(?m)^[A-Za-z0-9+/]{60,}={0,2}[ \t]*$`),
		repl: fixed("[REDACTED BASE64]"),
	},
	{ // user:password@ inside URLs
		re:   regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://[^\s/:@]+):[^\s/@]+@`),
		repl: func(s []string) string { return s[1] + ":[REDACTED]@" },
	},
	{ // Authorization headers
		re: regexp.MustCompile(`(?i)(\bauthorization["']?\s*[:=]\s*["']?)(?:(?:basic|bearer|token)\s+)?([^\s"',;]+)`),
		repl: func(s []string) string {
			if alreadyRedacted(s[2]) {
				return s[0]
			}
			return s[1] + "[REDACTED]"
		},
	},
	{ // a bearer token on its own
		re:   regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}`),
		repl: func(s []string) string { return s[1] + " [REDACTED]" },
	},
	{ // JSON web tokens
		re:   regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`),
		repl: fixed("[REDACTED JWT]"),
	},
	{ // tokens with well-known prefixes: AWS, GitHub, Slack, Google, Stripe
		re: regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b` +
			`|\bgh[pousr]_[A-Za-z0-9]{20,}` +
			`|\bgithub_pat_[A-Za-z0-9_]{20,}` +
			`|\bxox[abprs]-[A-Za-z0-9-]{10,}` +
			`|\bAIza[0-9A-Za-z_-]{35}\b` +
			`|\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}`),
		repl: fixed("[REDACTED TOKEN]"),
	},
	{ // name=value or name: value where the name sounds secret
		re: regexp.MustCompile(`(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth)[A-Za-z0-9_.-]*)(["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;&"']+)`),
		repl: func(s []string) string {
			if alreadyRedacted(s[3]) {
				return s[0]
			}
			return s[1] + s[2] + "[REDACTED]"
		},
	},
	{ // command line flags such as --password hunter2
		re: regexp.MustCompile(`(?i)(\s--?(?:password|passwd|pwd|token|secret|api-?key)(?:=|\s+))(\S+)`),
		repl: func(s []string) string {
			if alreadyRedacted(s[2]) {
				return s[0]
			}
			return s[1] + "[REDACTED]"
		},
	},
}

// Secrets masks likely secrets in s. It returns the new text and how many
// secrets it replaced. Running it twice on the same text changes nothing
// the second time.
func Secrets(s string) (string, int) {
	total := 0
	for _, r := range rules {
		var n int
		s, n = apply(s, r)
		total += n
	}
	return s, total
}

func apply(s string, r rule) (string, int) {
	locs := r.re.FindAllStringSubmatchIndex(s, -1)
	if len(locs) == 0 {
		return s, 0
	}
	var b strings.Builder
	last, changed := 0, 0
	for _, loc := range locs {
		sub := make([]string, len(loc)/2)
		for i := range sub {
			if loc[2*i] >= 0 {
				sub[i] = s[loc[2*i]:loc[2*i+1]]
			}
		}
		rep := r.repl(sub)
		b.WriteString(s[last:loc[0]])
		b.WriteString(rep)
		last = loc[1]
		if rep != sub[0] {
			changed++
		}
	}
	b.WriteString(s[last:])
	return b.String(), changed
}

// Controls removes characters that can disturb a terminal or disguise text:
// escape sequences and other control codes, plus zero-width and
// right-to-left override characters. Newlines and tabs are kept.
func Controls(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			return -1
		case (r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) ||
			(r >= 0x2066 && r <= 0x2069) || r == 0xfeff:
			return -1
		}
		return r
	}, s)
}
