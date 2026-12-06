package collector

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"testing"

	"github.com/Varun0856/nocturn/internal/safety"
)

var (
	_ LogSource = (*DockerCollector)(nil)
	_ LogSource = (*JournalLogs)(nil)
)

func frame(stream byte, s string) []byte {
	b := make([]byte, 8, 8+len(s))
	b[0] = stream
	binary.BigEndian.PutUint32(b[4:], uint32(len(s)))
	return append(b, s...)
}

// logSocket serves one container named "api". Each logs request's query is
// sent on the returned channel.
func logSocket(t *testing.T, tty bool, payload []byte) (string, <-chan url.Values) {
	t.Helper()
	queries := make(chan url.Values, 8)
	sock := startDockerSocket(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/api/json":
			fmt.Fprintf(w, `{"Config":{"Tty":%t}}`, tty)
		case "/containers/api/logs":
			queries <- r.URL.Query()
			w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	})
	return sock, queries
}

func TestDockerLogsDemux(t *testing.T) {
	payload := append(frame(1, "hello\n"), frame(2, "boom\n")...)
	sock, queries := logSocket(t, false, payload)

	got, err := NewDockerCollector(sock).Logs(context.Background(), "api", 20)
	if err != nil {
		t.Fatalf("Logs: %v", err)
	}
	if got != "hello\nboom\n" {
		t.Errorf("got %q, want stdout and stderr joined", got)
	}
	q := <-queries
	if q.Get("tail") != "20" || q.Get("stdout") != "1" || q.Get("stderr") != "1" {
		t.Errorf("query = %v", q)
	}
}

func TestDockerLogsTTY(t *testing.T) {
	sock, _ := logSocket(t, true, []byte("raw line\n"))
	got, err := NewDockerCollector(sock).Logs(context.Background(), "api", 10)
	if err != nil || got != "raw line\n" {
		t.Fatalf("Logs = %q, %v", got, err)
	}
}

func TestDockerLogsStripControlCharacters(t *testing.T) {
	sock, _ := logSocket(t, false, frame(1, "\x1b[31mred\x1b[0m\r\n"))
	got, err := NewDockerCollector(sock).Logs(context.Background(), "api", 10)
	if err != nil {
		t.Fatalf("Logs: %v", err)
	}
	if strings.ContainsAny(got, "\x1b\r") {
		t.Errorf("control characters survived: %q", got)
	}
}

func TestDockerLogsLineLimits(t *testing.T) {
	sock, queries := logSocket(t, false, nil)
	d := NewDockerCollector(sock)

	for lines, want := range map[int]string{0: "50", -5: "50", 9999: "500"} {
		if _, err := d.Logs(context.Background(), "api", lines); err != nil {
			t.Fatalf("Logs(%d): %v", lines, err)
		}
		if got := (<-queries).Get("tail"); got != want {
			t.Errorf("lines=%d sent tail=%s, want %s", lines, got, want)
		}
	}
}

func TestDockerLogsRejectBadNames(t *testing.T) {
	d := NewDockerCollector("/nonexistent/docker.sock")
	for _, name := range []string{"", "-f", "../etc", "a b", "api;x", "--all"} {
		_, err := d.Logs(context.Background(), name, 10)
		if err == nil || !strings.Contains(err.Error(), "invalid name") {
			t.Errorf("name %q: err = %v, want invalid name", name, err)
		}
	}
}

func TestDockerLogsMissingContainer(t *testing.T) {
	sock, _ := logSocket(t, false, nil)
	_, err := NewDockerCollector(sock).Logs(context.Background(), "ghost", 10)
	if err == nil || !strings.Contains(err.Error(), "no such container") {
		t.Fatalf("err = %v", err)
	}
}

func TestDockerLogsSocketMissing(t *testing.T) {
	_, err := NewDockerCollector("/nonexistent/docker.sock").Logs(context.Background(), "api", 10)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
}

func TestDockerLogsMalformedStreams(t *testing.T) {
	truncated := frame(1, "abc")
	binary.BigEndian.PutUint32(truncated[4:], 10) // claims 10 bytes, has 3

	tests := map[string][]byte{
		"unknown stream type": {9, 0, 0, 0, 0, 0, 0, 1, 'x'},
		"half a header":       {1, 0, 0},
		"truncated frame":     truncated,
	}
	for name, payload := range tests {
		t.Run(name, func(t *testing.T) {
			sock, _ := logSocket(t, false, payload)
			if _, err := NewDockerCollector(sock).Logs(context.Background(), "api", 10); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestDemuxRespectsLimit(t *testing.T) {
	_, err := demuxDockerLogs(strings.NewReader(string(frame(1, "0123456789"))), 5)
	if !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("err = %v, want ErrOutputTooLarge", err)
	}
}

const journalCmd = "journalctl -u nginx.service -n 50 --no-pager -o short-iso"

func TestJournalLogs(t *testing.T) {
	r := &FakeRunner{Outputs: map[string]string{
		journalCmd: "2026-12-05T10:00:00+0000 host nginx[1]: started\n\x1b[2Jevil\n",
	}}
	got, err := NewJournalLogs(r).Logs(context.Background(), "nginx.service", 0)
	if err != nil {
		t.Fatalf("Logs: %v", err)
	}
	if strings.Contains(got, "\x1b") || !strings.Contains(got, "started") {
		t.Errorf("got %q", got)
	}
	if len(r.Calls) != 1 || r.Calls[0] != journalCmd {
		t.Errorf("calls = %v", r.Calls)
	}
}

func TestJournalCommandIsReadOnly(t *testing.T) {
	for _, cmd := range []string{journalCmd, "journalctl -u user@1000.service -n 500 --no-pager -o short-iso"} {
		if res := safety.Classify(cmd); res.Level != safety.Read {
			t.Errorf("%q classifies as %s (%s), want read", cmd, res.Level, res.Reason)
		}
	}
}

func TestJournalRejectsBadNames(t *testing.T) {
	r := &FakeRunner{}
	for _, name := range []string{"", "-f", "nginx; rm", "a b"} {
		if _, err := NewJournalLogs(r).Logs(context.Background(), name, 10); err == nil {
			t.Errorf("name %q was accepted", name)
		}
	}
	if len(r.Calls) != 0 {
		t.Errorf("runner was called: %v", r.Calls)
	}
}

func TestJournalMissingBinaryIsUnavailable(t *testing.T) {
	r := &FakeRunner{Errors: map[string]error{journalCmd: fmt.Errorf("run: %w", exec.ErrNotFound)}}
	_, err := NewJournalLogs(r).Logs(context.Background(), "nginx.service", 0)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
}
