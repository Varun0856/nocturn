package redact

import (
	"strings"
	"testing"
)

func TestSecrets(t *testing.T) {
	ghToken := "ghp_" + strings.Repeat("a", 36)
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"

	tests := []struct {
		name string
		in   string
		leak string // must not appear in the output
		want string // must appear in the output
	}{
		{"password pair", "db password=hunter2 failed", "hunter2", "password=[REDACTED]"},
		{"env style", "DB_PASSWORD=hunter2", "hunter2", "DB_PASSWORD=[REDACTED]"},
		{"json", `{"api_key": "abc123xyz"}`, "abc123xyz", "[REDACTED]"},
		{"quoted yaml", `secret: 'topsecretvalue'`, "topsecretvalue", "secret: [REDACTED]"},
		{"auth header", "Authorization: Bearer abcdefghijklmnop", "abcdefghijklmnop", "Authorization: [REDACTED]"},
		{"basic header", "authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA", "[REDACTED]"},
		{"bare bearer", "retry with Bearer abcdefghijklmnop now", "abcdefghijklmnop", "Bearer [REDACTED]"},
		{"url credentials", "connect postgres://app:s3cret@db:5432/app", "s3cret", "postgres://app:[REDACTED]@db:5432/app"},
		{"aws key", "key AKIAIOSFODNN7EXAMPLE used", "AKIAIOSFODNN7EXAMPLE", "[REDACTED TOKEN]"},
		{"github token", "pushed with " + ghToken, ghToken, "[REDACTED TOKEN]"},
		{"jwt", "session " + jwt, jwt, "[REDACTED JWT]"},
		{"cli flag", "mysql --password hunter2 -h db", "hunter2", "--password [REDACTED]"},
		{"private key", "before\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\nabcdef\n-----END RSA PRIVATE KEY-----\nafter",
			"MIIEpAIBAAKCAQEA", "[REDACTED PRIVATE KEY]"},
		{"cut-off private key", "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq", "MIIEvQ", "[REDACTED PRIVATE KEY]"},
		{"key body without header", "line one\n" + strings.Repeat("A", 64) + "\nline three", strings.Repeat("A", 64), "[REDACTED BASE64]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, n := Secrets(tt.in)
			if strings.Contains(got, tt.leak) {
				t.Errorf("secret survived: %q", got)
			}
			if !strings.Contains(got, tt.want) {
				t.Errorf("output %q does not contain %q", got, tt.want)
			}
			if n < 1 {
				t.Errorf("count = %d, want at least 1", n)
			}
		})
	}
}

func TestPrivateKeyKeepsSurroundingText(t *testing.T) {
	in := "before\n-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\nafter"
	got, _ := Secrets(in)
	if !strings.Contains(got, "before") || !strings.Contains(got, "after") {
		t.Errorf("surrounding text was lost: %q", got)
	}
}

func TestOrdinaryLogLinesAreUntouched(t *testing.T) {
	lines := []string{
		"nginx: [emerg] bind() to 0.0.0.0:80 failed (98: Address already in use)",
		"Started Session 3 of User deploy.",
		"pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0",
		"Dec 06 10:00:01 host systemd[1]: nginx.service: Main process exited, code=exited, status=1/FAILURE",
		"basic configuration loaded",
	}
	for _, line := range lines {
		got, n := Secrets(line)
		if got != line || n != 0 {
			t.Errorf("Secrets(%q) = %q, %d; want it unchanged", line, got, n)
		}
	}
}

func TestSecretsCountsEachOne(t *testing.T) {
	_, n := Secrets("password=a1 token=b2")
	if n != 2 {
		t.Errorf("count = %d, want 2", n)
	}
}

func TestSecretsIsIdempotent(t *testing.T) {
	in := "password=hunter2 Authorization: Bearer abcdefghijklmnop postgres://app:s3cret@db/x\n" +
		"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"
	once, _ := Secrets(in)
	twice, n := Secrets(once)
	if once != twice || n != 0 {
		t.Errorf("second pass changed things: %q -> %q (%d)", once, twice, n)
	}
}

func TestControls(t *testing.T) {
	tests := map[string]string{
		"plain\ttext\nline":      "plain\ttext\nline",
		"\x1b[31mred\x1b[0m":     "[31mred[0m",
		"a\r\nb":                 "a\nb",
		"a\u202eb":               "ab", // right-to-left override
		"zero\u200bwidth":        "zerowidth",
		"bell\x07":               "bell",
		"keeps unicode: héllo ✓": "keeps unicode: héllo ✓",
	}
	for in, want := range tests {
		if got := Controls(in); got != want {
			t.Errorf("Controls(%q) = %q, want %q", in, got, want)
		}
	}
}
