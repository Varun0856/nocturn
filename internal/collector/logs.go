package collector

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// LogSource returns the most recent log lines for one named service or
// container. Log text is untrusted: it can contain anything an attacker can
// make a program print, so every implementation strips control characters.
type LogSource interface {
	Logs(ctx context.Context, name string, lines int) (string, error)
}

const (
	defaultLogLines = 50
	maxLogLines     = 500
	maxLogBytes     = 1 << 20 // 1 MiB
)

// validLogName allows the characters real unit and container names use, and
// insists on a letter or digit first so a name can never look like a flag.
var validLogName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@:-]*$`)

// checkLogRequest validates name and brings lines into the allowed range.
func checkLogRequest(name string, lines int) (int, error) {
	if !validLogName.MatchString(name) {
		return 0, fmt.Errorf("logs: invalid name %q", name)
	}
	switch {
	case lines <= 0:
		lines = defaultLogLines
	case lines > maxLogLines:
		lines = maxLogLines
	}
	return lines, nil
}

// cleanLog removes control characters, keeping newlines and tabs. Without
// this, a log line holding terminal escape codes could redraw or hide parts
// of the dashboard.
func cleanLog(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			return -1
		}
		return r
	}, s)
}

// ---- systemd ---------------------------------------------------------------

// JournalLogs reads a unit's logs with journalctl, through a Runner.
type JournalLogs struct {
	runner Runner
}

// NewJournalLogs uses the given Runner (SafeRunner in production).
func NewJournalLogs(r Runner) *JournalLogs { return &JournalLogs{runner: r} }

// Logs returns the last lines of the unit's journal.
func (j *JournalLogs) Logs(ctx context.Context, unit string, lines int) (string, error) {
	lines, err := checkLogRequest(unit, lines)
	if err != nil {
		return "", err
	}
	cmd := fmt.Sprintf("journalctl -u %s -n %d --no-pager -o short-iso", unit, lines)
	out, err := j.runner.Run(ctx, cmd)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return "", fmt.Errorf("journalctl: %w", ErrUnavailable)
		}
		return "", fmt.Errorf("journalctl: %w", err)
	}
	return cleanLog(out), nil
}

// ---- docker ----------------------------------------------------------------

// Logs returns the last lines of a container's logs, stdout and stderr
// together, using the Docker API. The `docker logs` command is avoided
// because it sends the container's stderr to its own stderr, which the
// Runner does not capture.
func (d *DockerCollector) Logs(ctx context.Context, name string, lines int) (result string, retErr error) {
	lines, err := checkLogRequest(name, lines)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(d.socket); errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("docker: %w", ErrUnavailable)
	}

	escaped := url.PathEscape(name)

	// Containers started with a TTY send raw text; others send framed
	// text, so we need to know which one this is.
	resp, err := d.get(ctx, "/containers/"+escaped+"/json")
	if err != nil {
		return "", err
	}
	var info struct {
		Config struct{ Tty bool }
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 10<<20)).Decode(&info)
	closeErr := resp.Body.Close()

	if err != nil {
		return "", errors.Join(
			fmt.Errorf("docker: decode container info: %w", err),
			wrapCloseError(closeErr),
		)
	}

	if closeErr != nil {
		return "", fmt.Errorf("docker: close container info response: %w", closeErr)
	}

	query := url.Values{
		"stdout": {"1"},
		"stderr": {"1"},
		"tail":   {strconv.Itoa(lines)},
	}
	resp, err = d.get(ctx, "/containers/"+escaped+"/logs?"+query.Encode())
	if err != nil {
		return "", err
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			retErr = errors.Join(
				retErr,
				fmt.Errorf("docker: close logs response: %w", err),
			)
		}
	}()

	var text string
	if info.Config.Tty {
		text, err = readRawLogs(resp.Body, maxLogBytes)
	} else {
		text, err = demuxDockerLogs(resp.Body, maxLogBytes)
	}
	if err != nil {
		return "", err
	}
	return cleanLog(text), nil
}

// get performs a GET against the daemon and turns bad statuses into errors.
// On success the caller must close the body.
func (d *DockerCollector) get(ctx context.Context, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.baseURL+path, nil)
	if err != nil {
		return nil, fmt.Errorf("docker: %w", err)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("docker: %w (is the daemon running, and are you in the docker group?)", err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return resp, nil

	case http.StatusNotFound:
		closeErr := resp.Body.Close()
		err := errors.New("docker: no such container")
		if closeErr != nil {
			return nil, errors.Join(
				err,
				fmt.Errorf("docker: close response body: %w", closeErr),
			)
		}
		return nil, err

	default:
		statusErr := fmt.Errorf("docker: unexpected response %s", resp.Status)
		closeErr := resp.Body.Close()
		if closeErr != nil {
			return nil, errors.Join(
				statusErr,
				fmt.Errorf("docker: close response body: %w", closeErr),
			)
		}
		return nil, statusErr
	}
}

func readRawLogs(r io.Reader, limit int) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return "", fmt.Errorf("docker: read logs: %w", err)
	}
	if len(b) > limit {
		return "", fmt.Errorf("docker: logs: %w (limit %d bytes)", ErrOutputTooLarge, limit)
	}
	return string(b), nil
}

// demuxDockerLogs reads Docker's framed log stream. Each frame is an 8-byte
// header (stream type, three zero bytes, big-endian payload size) followed by
// the payload. Stream 1 is stdout and 2 is stderr; both are kept.
func demuxDockerLogs(r io.Reader, limit int) (string, error) {
	var out bytes.Buffer
	var hdr [8]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return out.String(), nil // clean end between frames
			}
			return "", fmt.Errorf("docker: read log frame header: %w", err)
		}
		if hdr[0] > 2 {
			return "", fmt.Errorf("docker: unexpected log stream type %d", hdr[0])
		}
		size := int64(binary.BigEndian.Uint32(hdr[4:8]))
		if size > int64(limit-out.Len()) {
			return "", fmt.Errorf("docker: logs: %w (limit %d bytes)", ErrOutputTooLarge, limit)
		}
		if _, err := io.CopyN(&out, r, size); err != nil {
			return "", fmt.Errorf("docker: read log frame: %w", err)
		}
	}
}

func wrapCloseError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("docker: close response body: %w", err)
}
