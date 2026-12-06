package redact

import "testing"

func FuzzSecrets(f *testing.F) {
	for _, seed := range []string{
		"password=hunter2",
		"DB_PASSWORD=hunter2 and more",
		`{"api_key": "abc123xyz"}`,
		"Authorization: Bearer abcdefghijklmnop",
		"postgres://app:s3cret@db:5432/app",
		"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
		"-----BEGIN PRIVATE KEY-----\nMIIEvQ",
		"mysql --password hunter2 -h db",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop",
		"nginx: [emerg] bind() to 0.0.0.0:80 failed",
		"",
	} {
		f.Add(seed)
	}

	// Masking text that is already masked must change nothing.
	f.Fuzz(func(t *testing.T, s string) {
		once, n := Secrets(s)
		if n < 0 {
			t.Fatalf("negative count %d", n)
		}
		twice, again := Secrets(once)
		if once != twice || again != 0 {
			t.Errorf("not idempotent:\n input: %q\n once:  %q\n twice: %q (%d more)", s, once, twice, again)
		}
	})
}

func isForbidden(r rune) bool {
	switch {
	case r == '\n' || r == '\t':
		return false
	case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
		return true
	case (r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) ||
		(r >= 0x2066 && r <= 0x2069) || r == 0xfeff:
		return true
	}
	return false
}

func FuzzControls(f *testing.F) {
	for _, seed := range []string{"plain", "\x1b[31mred\x1b[0m", "a\u202eb", "a\r\nb", "\x00", "tab\there"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, r := range Controls(s) {
			if isForbidden(r) {
				t.Fatalf("Controls(%q) left the character %U in the output", s, r)
			}
		}
	})
}
