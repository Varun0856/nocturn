package collector

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// statLine builds a /proc/<pid>/stat line with the fields we read in the
// right places: state, ppid, utime, stime, threads, starttime and rss.
func statLine(pid int, comm, state string, ppid int, utime, stime uint64, threads int, start uint64, rssPages int64) string {
	return fmt.Sprintf("%d (%s) %s %d %d %d 0 -1 4194560 100 0 0 0 %d %d 0 0 20 0 %d 0 %d 1073741824 %d 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0",
		pid, comm, state, ppid, pid, pid, utime, stime, threads, start, rssPages)
}

type fakeProc struct {
	pid          int
	comm, state  string
	ppid         int
	utime, stime uint64
	threads      int
	start        uint64
	rssPages     int64
	cmdline      string // NUL-separated, as the kernel gives it
	uid          int
}

func writeProc(t *testing.T, root string, p fakeProc) {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(p.pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("stat", statLine(p.pid, p.comm, p.state, p.ppid, p.utime, p.stime, p.threads, p.start, p.rssPages))
	write("cmdline", p.cmdline)
	write("status", fmt.Sprintf("Name:\t%s\nUid:\t%d\t%d\t%d\t%d\n", p.comm, p.uid, p.uid, p.uid, p.uid))
}

func TestParseProcStat(t *testing.T) {
	line := statLine(1187, "my (odd) app", "S", 1, 4500, 500, 8, 98765, 25600)
	p, times, err := parseProcStat(line, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "my (odd) app" || p.State != "S" || p.PPID != 1 || p.Threads != 8 || p.RSSBytes != 25600*4096 {
		t.Errorf("process = %+v", p)
	}
	if times.ticks != 5000 || times.start != 98765 {
		t.Errorf("times = %+v", times)
	}
}

func TestParseProcStatRejectsBadInput(t *testing.T) {
	for name, line := range map[string]string{
		"no parentheses": "1187 postgres S 1",
		"too few fields": "1187 (x) S 1 2 3",
		"bad number":     "1187 (x) S one 1187 1187 0 -1 4194560 100 0 0 0 1 1 0 0 20 0 1 0 5 1 1",
	} {
		if _, _, err := parseProcStat(line, 4096); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestCmdlineText(t *testing.T) {
	if got := cmdlineText([]byte("postgres\x00-D\x00/var/lib/pgdata\x00")); got != "postgres -D /var/lib/pgdata" {
		t.Errorf("got %q", got)
	}
	if got := cmdlineText([]byte("a\x1b[2Jb\nc\x00")); got != "a[2Jbc" {
		t.Errorf("control characters survived: %q", got)
	}
	if got := cmdlineText(nil); got != "" {
		t.Errorf("an empty command line should stay empty, got %q", got)
	}
	long := cmdlineText([]byte(string(make([]byte, 0)) + fmt.Sprintf("%0600d", 7)))
	if r := []rune(long); len(r) != maxCmdline+1 {
		t.Errorf("a long command line should be cut to %d characters, got %d", maxCmdline, len(r)-1)
	}
}

func TestParseUID(t *testing.T) {
	if uid, ok := parseUID("Name:\tx\nUid:\t1000\t1001\t1002\t1003\nGid:\t5\n"); !ok || uid != 1000 {
		t.Errorf("uid = %d, %v", uid, ok)
	}
	for _, bad := range []string{"", "Name:\tx\n", "Uid:\n", "Uid:\tabc\n"} {
		if _, ok := parseUID(bad); ok {
			t.Errorf("%q should not parse", bad)
		}
	}
}

func TestCollectReadsProcesses(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, fakeProc{pid: 1187, comm: "postgres", state: "S", ppid: 1, utime: 10, stime: 5, threads: 8, start: 1, rssPages: 100, cmdline: "postgres\x00-D\x00/data\x00", uid: 999})
	writeProc(t, root, fakeProc{pid: 2, comm: "kthreadd", state: "S", ppid: 0, threads: 1, start: 1})
	// Things in /proc that are not processes, and a process that vanished:
	for _, junk := range []string{"self", "net", "sys"} {
		if err := os.MkdirAll(filepath.Join(root, junk), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "4242"), 0o755); err != nil { // no stat file
		t.Fatal(err)
	}

	lookups := 0
	c := &ProcessCollector{ProcDir: root, LookupUser: func(uid int) string { lookups++; return "user" + strconv.Itoa(uid) }}
	got, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d processes: %+v", len(got), got)
	}

	byPID := map[int]Process{}
	for _, p := range got {
		byPID[p.PID] = p
	}
	pg := byPID[1187]
	if pg.Name != "postgres" || pg.User != "user999" || pg.Cmdline != "postgres -D /data" || pg.RSSBytes != 100*uint64(os.Getpagesize()) {
		t.Errorf("postgres = %+v", pg)
	}
	if kt := byPID[2]; kt.DisplayName() != "[kthreadd]" {
		t.Errorf("a kernel thread should show as [name], got %q", kt.DisplayName())
	}
	if _, err := c.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if lookups != 2 { // uid 999 and uid 0, once each, then cached
		t.Errorf("looked up users %d times, want 2 (the answers are cached)", lookups)
	}
}

func TestCPUPercentFromTwoCollections(t *testing.T) {
	root := t.TempDir()
	clock := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	c := &ProcessCollector{ProcDir: root, Now: func() time.Time { return clock }, LookupUser: func(int) string { return "u" }}
	ctx := context.Background()

	p := fakeProc{pid: 1187, comm: "postgres", state: "S", ppid: 1, utime: 900, stime: 100, threads: 1, start: 500, rssPages: 10}
	writeProc(t, root, p)
	first, err := c.Collect(ctx)
	if err != nil || first[0].CPUPercent != 0 {
		t.Fatalf("the first collection has nothing to compare with: %+v, %v", first, err)
	}

	clock = clock.Add(2 * time.Second)
	p.utime, p.stime = p.utime+150, p.stime+50 // 200 ticks in 2 s = 100 ticks per second = one whole core
	writeProc(t, root, p)
	second, _ := c.Collect(ctx)
	if got := second[0].CPUPercent; got < 99.99 || got > 100.01 {
		t.Errorf("CPU = %v, want 100", got)
	}

	clock = clock.Add(2 * time.Second)
	p.start, p.utime = 999, p.utime+100 // the same pid, but a different process
	writeProc(t, root, p)
	third, _ := c.Collect(ctx)
	if third[0].CPUPercent != 0 {
		t.Errorf("a reused pid must not inherit the old process's CPU, got %v", third[0].CPUPercent)
	}
}

func TestCollectWithoutProc(t *testing.T) {
	c := &ProcessCollector{ProcDir: filepath.Join(t.TempDir(), "nope")}
	if _, err := c.Collect(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
}

func TestCollectHonoursCancellation(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, fakeProc{pid: 5, comm: "x", state: "S", threads: 1, start: 1})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (&ProcessCollector{ProcDir: root}).Collect(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestTopByCPUAndMemory(t *testing.T) {
	ps := []Process{
		{PID: 1, Name: "a", CPUPercent: 5, RSSBytes: 300},
		{PID: 2, Name: "b", CPUPercent: 50, RSSBytes: 100},
		{PID: 3, Name: "c", CPUPercent: 50, RSSBytes: 200},
		{PID: 4, Name: "d", CPUPercent: 1, RSSBytes: 900},
	}
	cpu := TopByCPU(ps, 2)
	if len(cpu) != 2 || cpu[0].PID != 3 || cpu[1].PID != 2 {
		t.Errorf("TopByCPU = %+v (ties go to the bigger process)", cpu)
	}
	mem := TopByMemory(ps, 3)
	if len(mem) != 3 || mem[0].PID != 4 || mem[1].PID != 1 || mem[2].PID != 3 {
		t.Errorf("TopByMemory = %+v", mem)
	}
	if ps[0].PID != 1 || ps[3].PID != 4 {
		t.Error("the input must not be reordered")
	}
	if all := TopByCPU(ps, 0); len(all) != 4 {
		t.Errorf("n <= 0 should mean everything, got %d", len(all))
	}
}

func TestProcessTree(t *testing.T) {
	ps := []Process{
		{PID: 12, PPID: 10, Name: "worker2"},
		{PID: 1, PPID: 0, Name: "init"},
		{PID: 10, PPID: 1, Name: "supervisor"},
		{PID: 11, PPID: 10, Name: "worker1"},
		{PID: 20, PPID: 999, Name: "orphan"}, // its parent is not in the list
		{PID: 30, PPID: 31, Name: "loopA"},   // each other's parents: corrupt data
		{PID: 31, PPID: 30, Name: "loopB"},
	}
	rows := ProcessTree(ps)
	if len(rows) != len(ps) {
		t.Fatalf("got %d rows for %d processes: every process must appear exactly once", len(rows), len(ps))
	}

	type want struct {
		pid, depth int
	}
	expected := []want{{1, 0}, {10, 1}, {11, 2}, {12, 2}, {20, 0}, {30, 0}, {31, 1}}
	for i, w := range expected {
		if rows[i].PID != w.pid || rows[i].Depth != w.depth {
			t.Errorf("row %d = pid %d depth %d, want pid %d depth %d", i, rows[i].PID, rows[i].Depth, w.pid, w.depth)
		}
	}
}
