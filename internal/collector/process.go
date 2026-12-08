package collector

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// clockTicks is how many units the kernel's CPU counters advance per second
// (USER_HZ). It is 100 on every mainstream Linux architecture.
const clockTicks = 100

const maxCmdline = 512

// Process is one running program.
type Process struct {
	PID, PPID  int
	Name       string // the short name the kernel keeps (at most 15 characters)
	Cmdline    string // the full command line; empty for kernel threads
	User       string
	State      string // R running, S sleeping, D waiting on disk, Z zombie, T stopped
	Threads    int
	RSSBytes   uint64  // memory held in RAM
	CPUPercent float64 // percent of one core since the previous collection; 0 on the first
}

// DisplayName is the command line, or [name] for kernel threads, which have none.
func (p Process) DisplayName() string {
	if p.Cmdline != "" {
		return p.Cmdline
	}
	return "[" + p.Name + "]"
}

type procTimes struct{ ticks, start uint64 }

// ProcessCollector lists processes from /proc. It remembers the previous
// collection, because CPU use is the change between two readings.
type ProcessCollector struct {
	ProcDir    string               // usually /proc
	Now        func() time.Time     // nil means time.Now
	LookupUser func(uid int) string // nil means the system user database

	mu     sync.Mutex
	prev   map[int]procTimes
	prevAt time.Time
	users  map[int]string
}

// NewProcessCollector returns a ProcessCollector that reads the real /proc.
func NewProcessCollector() *ProcessCollector { return &ProcessCollector{ProcDir: "/proc"} }

func (c *ProcessCollector) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Collect reads every process. A process that exits while we look, or that we
// are not allowed to read, is skipped.
func (c *ProcessCollector) Collect(ctx context.Context) ([]Process, error) {
	entries, err := os.ReadDir(c.ProcDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("processes: %w (needs Linux)", ErrUnavailable)
	}
	if err != nil {
		return nil, fmt.Errorf("processes: %w", err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	elapsed := now.Sub(c.prevAt).Seconds()
	pageSizeInt := os.Getpagesize()
	if pageSizeInt <= 0 {
		return nil, fmt.Errorf("processes: invalid page size: %d", pageSizeInt)
	}
	pageSize := uint64(pageSizeInt)
	cur := make(map[int]procTimes, len(entries))
	out := make([]Process, 0, len(entries))
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pid, convErr := strconv.Atoi(e.Name())
		if convErr != nil || pid <= 0 {
			continue
		}
		p, times, ok := c.read(pid, pageSize)
		if !ok {
			continue
		}
		cur[pid] = times
		// The same pid with a different start time is a different process.
		if before, seen := c.prev[pid]; seen && elapsed > 0 && before.start == times.start && times.ticks >= before.ticks {
			p.CPUPercent = 100 * float64(times.ticks-before.ticks) / (clockTicks * elapsed)
		}
		out = append(out, p)
	}
	c.prev, c.prevAt = cur, now
	return out, nil
}

func (c *ProcessCollector) read(pid int, pageSize uint64) (Process, procTimes, bool) {
	dir := filepath.Join(c.ProcDir, strconv.Itoa(pid))
	stat, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return Process{}, procTimes{}, false
	}
	p, times, err := parseProcStat(string(stat), pageSize)
	if err != nil {
		return Process{}, procTimes{}, false
	}
	p.PID = pid
	if raw, err := os.ReadFile(filepath.Join(dir, "cmdline")); err == nil {
		p.Cmdline = cmdlineText(raw)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "status")); err == nil {
		if uid, ok := parseUID(string(raw)); ok {
			p.User = c.userName(uid)
		}
	}
	return p, times, true
}

func (c *ProcessCollector) userName(uid int) string {
	if name, ok := c.users[uid]; ok {
		return name
	}
	lookup := c.LookupUser
	if lookup == nil {
		lookup = systemUserName
	}
	name := lookup(uid)
	if c.users == nil {
		c.users = map[int]string{}
	}
	c.users[uid] = name
	return name
}

func systemUserName(uid int) string {
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		return u.Username
	}
	return strconv.Itoa(uid)
}

// parseProcStat reads /proc/<pid>/stat. The name sits in parentheses and may
// itself contain spaces and parentheses, so the fields are counted from the
// last closing one:
//
//	state ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt
//	utime stime cutime cstime priority nice num_threads itrealvalue
//	starttime vsize rss ...
func parseProcStat(data string, pageSize uint64) (Process, procTimes, error) {
	open := strings.IndexByte(data, '(')
	end := strings.LastIndexByte(data, ')')
	if open < 0 || end < open {
		return Process{}, procTimes{}, errors.New("processes: unexpected stat format")
	}
	fields := strings.Fields(data[end+1:])
	if len(fields) < 22 {
		return Process{}, procTimes{}, fmt.Errorf("processes: stat has %d fields after the name, want at least 22", len(fields))
	}

	var bad error
	u := func(i int) uint64 {
		v, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil && bad == nil {
			bad = err
		}
		return v
	}
	ppidValue, utime, stime, threadsValue, start := u(1), u(11), u(12), u(17), u(19)

	maxInt := uint64(^uint(0) >> 1)
	if ppidValue > maxInt || threadsValue > maxInt {
		return Process{}, procTimes{}, errors.New("processes: PPID or thread count overflows int")
	}
	ppid, threads := int(ppidValue), int(threadsValue)
	rssPages, err := strconv.ParseInt(fields[21], 10, 64)
	if err != nil && bad == nil {
		bad = err
	}
	if bad != nil {
		return Process{}, procTimes{}, fmt.Errorf("processes: bad stat: %w", bad)
	}
	rssPages = max(rssPages, 0)

	return Process{
		PPID:     ppid,
		Name:     dropControls(data[open+1 : end]),
		State:    fields[0],
		Threads:  threads,
		RSSBytes: uint64(rssPages) * pageSize,
	}, procTimes{ticks: utime + stime, start: start}, nil
}

// cmdlineText turns the NUL-separated command line into one line of text.
func cmdlineText(raw []byte) string {
	text := strings.ReplaceAll(strings.TrimRight(string(raw), "\x00"), "\x00", " ")
	text = strings.TrimSpace(dropControls(text))
	if r := []rune(text); len(r) > maxCmdline {
		text = string(r[:maxCmdline]) + "…"
	}
	return text
}

func parseUID(status string) (int, bool) {
	for _, line := range strings.Split(status, "\n") {
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			if f := strings.Fields(rest); len(f) > 0 {
				if uid, err := strconv.Atoi(f[0]); err == nil {
					return uid, true
				}
			}
			return 0, false
		}
	}
	return 0, false
}

// TopByCPU returns up to n processes, busiest first. The input is not changed.
func TopByCPU(ps []Process, n int) []Process {
	return top(ps, n, func(a, b Process) int {
		if c := cmp.Compare(b.CPUPercent, a.CPUPercent); c != 0 {
			return c
		}
		if c := cmp.Compare(b.RSSBytes, a.RSSBytes); c != 0 {
			return c
		}
		return cmp.Compare(a.PID, b.PID)
	})
}

// TopByMemory returns up to n processes, biggest first. The input is not changed.
func TopByMemory(ps []Process, n int) []Process {
	return top(ps, n, func(a, b Process) int {
		if c := cmp.Compare(b.RSSBytes, a.RSSBytes); c != 0 {
			return c
		}
		if c := cmp.Compare(b.CPUPercent, a.CPUPercent); c != 0 {
			return c
		}
		return cmp.Compare(a.PID, b.PID)
	})
}

func top(ps []Process, n int, order func(a, b Process) int) []Process {
	out := slices.Clone(ps)
	slices.SortFunc(out, order)
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

// TreeRow is a process placed in a tree: Depth is how many parents it has.
type TreeRow struct {
	Process
	Depth int
}

// ProcessTree orders processes so that each one follows its parent, with
// children in pid order. A process whose parent is not in the list becomes a
// root, so partial lists and odd data still show every process once.
func ProcessTree(ps []Process) []TreeRow {
	index := make(map[int]int, len(ps))
	for i, p := range ps {
		index[p.PID] = i
	}
	children := map[int][]int{}
	var roots []int
	for i, p := range ps {
		if _, ok := index[p.PPID]; ok && p.PPID != p.PID {
			children[p.PPID] = append(children[p.PPID], i)
		} else {
			roots = append(roots, i)
		}
	}
	byPID := func(a, b int) int { return cmp.Compare(ps[a].PID, ps[b].PID) }
	slices.SortFunc(roots, byPID)
	for _, kids := range children {
		slices.SortFunc(kids, byPID)
	}

	out := make([]TreeRow, 0, len(ps))
	seen := make([]bool, len(ps))
	var walk func(i, depth int)
	walk = func(i, depth int) {
		if seen[i] {
			return
		}
		seen[i] = true
		out = append(out, TreeRow{Process: ps[i], Depth: depth})
		for _, child := range children[ps[i].PID] {
			walk(child, depth+1)
		}
	}
	for _, r := range roots {
		walk(r, 0)
	}
	// Processes that are each other's ancestors (corrupt data) have no root.
	all := make([]int, len(ps))
	for i := range all {
		all[i] = i
	}
	slices.SortFunc(all, byPID)
	for _, i := range all {
		walk(i, 0)
	}
	return out
}

// dropControls removes every control character, newlines and tabs included,
// from short identifiers such as names and mount points.
func dropControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return -1
		}
		return r
	}, s)
}
