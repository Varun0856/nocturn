package collector

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Kinds of kernel event.
const (
	KernelOOM      = "oom-kill"  // the kernel killed a process because memory ran out
	KernelSegfault = "segfault"  // a program crashed
	KernelHungTask = "hung-task" // something waited a very long time, usually for a disk
	KernelIOError  = "io-error"  // the disk reported failed reads or writes
)

// KernelEvent is one thing the kernel logged that an operator should know about.
type KernelEvent struct {
	Time        time.Time
	Kind        string
	Process     string // the program, or for I/O errors the device
	PID         int
	Detail      string // the log line, cleaned
	CgroupLimit bool   // an OOM kill caused by a container's or service's limit, not by the machine
}

// kernelCommand reads this boot's kernel messages. All of its flags are on
// the read-only list, so no approval is involved.
const kernelCommand = "journalctl -k -b -n 1000 --no-pager -o short-iso"

// KernelCollector looks for out-of-memory kills, crashes, hung tasks and disk
// errors in the kernel log.
type KernelCollector struct {
	runner Runner
	TTL    time.Duration    // how long an answer is reused; reading the journal is not free
	Now    func() time.Time // nil means time.Now

	mu     sync.Mutex
	at     time.Time
	events []KernelEvent
	err    error
	have   bool
}

// NewKernelCollector reads the kernel log through runner (SafeRunner in production).
func NewKernelCollector(r Runner) *KernelCollector {
	return &KernelCollector{runner: r, TTL: 30 * time.Second}
}

func (k *KernelCollector) clock() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

// Collect returns the events from this boot, oldest first.
func (k *KernelCollector) Collect(ctx context.Context) ([]KernelEvent, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.clock()
	if k.have && now.Sub(k.at) < k.TTL {
		return slices.Clone(k.events), k.err
	}

	out, err := k.runner.Run(ctx, kernelCommand)
	var events []KernelEvent
	switch {
	case err != nil && errors.Is(err, exec.ErrNotFound):
		err = fmt.Errorf("kernel messages: journalctl is not installed: %w", ErrUnavailable)
	case err != nil:
		err = fmt.Errorf("kernel messages: %w", err)
	case strings.TrimSpace(out) == "":
		// A running system always has kernel messages, so nothing means we may not read them.
		err = fmt.Errorf("kernel messages: the journal returned nothing; reading it needs root or membership of the systemd-journal or adm group: %w", ErrUnavailable)
	default:
		events = parseKernelLog(out)
	}

	if ctx.Err() == nil { // never remember an answer that was cut short
		k.at, k.events, k.err, k.have = now, events, err, true
	}
	return slices.Clone(events), err
}

var (
	oomKilledRe  = regexp.MustCompile(`Killed process (\d+) \(([^)]*)\)`)
	segfaultRe   = regexp.MustCompile(`(\S+)\[(\d+)\]: segfault at`)
	trapRe       = regexp.MustCompile(`traps: (\S+)\[(\d+)\] (?:general protection|trap)`)
	hungTaskRe   = regexp.MustCompile(`INFO: task (\S+):(\d+) blocked for more than (\d+) seconds`)
	blockIOErrRe = regexp.MustCompile(`(?:I/O error, dev|Buffer I/O error on dev) ([\w./-]+)`)
	ext4ErrRe    = regexp.MustCompile(`EXT4-fs error \(device ([\w./-]+)\)`)
)

var journalTimeLayouts = []string{
	"2006-01-02T15:04:05-0700",
	"2006-01-02T15:04:05.000000-0700",
	time.RFC3339,
	time.RFC3339Nano,
}

func parseJournalTime(s string) (time.Time, bool) {
	for _, layout := range journalTimeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// parseKernelLog turns `journalctl -o short-iso` output into events. Lines
// that are not kernel messages, or whose time cannot be read, are skipped.
func parseKernelLog(out string) []KernelEvent {
	var events []KernelEvent
	for _, line := range strings.Split(out, "\n") {
		stamp, rest, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		_, msg, found := strings.Cut(rest, "kernel: ")
		if !found {
			continue
		}
		t, ok := parseJournalTime(stamp)
		if !ok {
			continue
		}
		ev, ok := classifyKernelMessage(msg)
		if !ok {
			continue
		}
		ev.Time = t

		// One kill can be logged twice in a row; count it once.
		if n := len(events); n > 0 && ev.Kind == KernelOOM && events[n-1].Kind == KernelOOM &&
			events[n-1].PID == ev.PID && ev.Time.Sub(events[n-1].Time) < 10*time.Second {
			continue
		}
		events = append(events, ev)
	}
	if len(events) > 200 {
		events = events[len(events)-200:]
	}
	return events
}

func classifyKernelMessage(msg string) (KernelEvent, bool) {
	detail := clipRunes(cleanLog(strings.TrimSpace(msg)), 300)

	if m := oomKilledRe.FindStringSubmatch(msg); m != nil {
		pid, _ := strconv.Atoi(m[1])
		return KernelEvent{
			Kind: KernelOOM, PID: pid, Process: dropControls(m[2]), Detail: detail,
			CgroupLimit: strings.Contains(msg, "Memory cgroup"),
		}, true
	}
	for _, re := range []*regexp.Regexp{segfaultRe, trapRe} {
		if m := re.FindStringSubmatch(msg); m != nil {
			pid, _ := strconv.Atoi(m[2])
			return KernelEvent{Kind: KernelSegfault, PID: pid, Process: dropControls(m[1]), Detail: detail}, true
		}
	}
	if m := hungTaskRe.FindStringSubmatch(msg); m != nil {
		pid, _ := strconv.Atoi(m[2])
		return KernelEvent{Kind: KernelHungTask, PID: pid, Process: dropControls(m[1]), Detail: detail}, true
	}
	for _, re := range []*regexp.Regexp{blockIOErrRe, ext4ErrRe} {
		if m := re.FindStringSubmatch(msg); m != nil {
			return KernelEvent{Kind: KernelIOError, Process: dropControls(m[1]), Detail: detail}, true
		}
	}
	return KernelEvent{}, false
}

func clipRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
