package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/detector"
)

func testDetectConfig() detector.Config {
	c := detector.DefaultConfig()
	c.CPUs = 4
	return c
}

// richReading is sampleReading with everything the wider collectors provide.
func richReading() Reading {
	r := sampleReading()
	snap := &r.Snapshot
	snap.HavePressure = true
	snap.Pressure = collector.Pressure{CPUSome: 3, MemorySome: 12, MemoryFull: 4, IOSome: 1}
	snap.Filesystems = []collector.Filesystem{
		{Mount: "/", Device: "/dev/nvme0n1p2", Type: "ext4", TotalBytes: 100 << 30, FreeBytes: 40 << 30, InodesTotal: 1000, InodesFree: 100},
		{Mount: "/data", Device: "/dev/sdb1", Type: "xfs", TotalBytes: 500 << 30, FreeBytes: 100 << 30},
		{Mount: "/boot/efi", Device: "/dev/nvme0n1p1", Type: "vfat", TotalBytes: 512 << 20, FreeBytes: 450 << 20},
	}
	snap.Processes = []collector.Process{
		{PID: 1, PPID: 0, Name: "systemd", Cmdline: "/sbin/init", User: "root", State: "S", Threads: 1, RSSBytes: 14 << 20},
		{PID: 2, PPID: 0, Name: "kthreadd", User: "root", State: "S", Threads: 1},
		{PID: 1187, PPID: 1, Name: "postgres", Cmdline: "postgres --password hunter2 -D /data", User: "postgres", State: "S", Threads: 8, RSSBytes: 2 << 30, CPUPercent: 45.2},
		{PID: 1300, PPID: 1187, Name: "postgres", Cmdline: "postgres: checkpointer", User: "postgres", State: "S", RSSBytes: 100 << 20, CPUPercent: 1.5},
		{PID: 2000, PPID: 1, Name: "api", Cmdline: "/usr/bin/api --listen :8080", User: "app", State: "R", Threads: 6, RSSBytes: 300 << 20, CPUPercent: 80},
		{PID: 99, PPID: 1, Name: "defunct", State: "Z", User: "app"},
	}
	snap.Network = collector.Network{
		Listeners: []collector.Listener{
			{Proto: "tcp", Address: "127.0.0.1", Port: 5432, PID: 1187, Process: "postgres"},
			{Proto: "tcp", Address: "0.0.0.0", Port: 80, PID: 1210, Process: "nginx"},
			{Proto: "tcp", Address: "0.0.0.0", Port: 6379, PID: 1033, Process: "redis-server"},
			{Proto: "udp", Address: "127.0.0.53", Port: 53},
		},
		TCP: map[string]int{"ESTABLISHED": 41, "TIME_WAIT": 3, "LISTEN": 3},
	}
	snap.KernelEvents = []collector.KernelEvent{
		{Time: snap.Time.Add(-14 * time.Minute), Kind: collector.KernelOOM, Process: "postgres", PID: 1187},
	}
	return r
}

func richModel(t *testing.T) (Model, *fakes) { return testModelAt(t, richReading()) }

func indexOf(s, sub string) int { return strings.Index(s, sub) }

// ---- tabs ------------------------------------------------------------------

func TestSixTabsAndTheirCounts(t *testing.T) {
	m, _ := richModel(t)
	mustContain(t, view(m), "1 Overview", "2 Containers (2)", "3 Services (2)", "4 Processes (6)", "5 Network (4)", "6 History")
	for key, want := range map[string]string{"4": "Processes", "5": "Network", "6": "History"} {
		m2 := keys(m, key)
		if m2.tab != tabID(key[0]-'1') {
			t.Errorf("key %s opened tab %d", key, m2.tab)
		}
		mustContain(t, view(m2), want)
	}
	m = keys(m, "tab", "tab", "tab", "tab")
	if m.tab != tabProcesses+1 {
		t.Errorf("four tabs along from overview should be Network, got %d", m.tab)
	}
	m = keys(m, "shift+tab")
	if m.tab != tabProcesses {
		t.Errorf("shift+tab should go back to Processes, got %d", m.tab)
	}
}

// ---- processes -------------------------------------------------------------

func TestProcessesTab(t *testing.T) {
	m, _ := richModel(t)
	out := view(keys(m, "4"))
	mustContain(t, out, "Processes · by CPU", "PID", "USER", "CPU%▼", "MEMORY", "STATE", "COMMAND",
		"/usr/bin/api", "postgres", "/sbin/init", "45.2", "80.0", "[defunct]")
	if strings.Contains(out, "kthreadd") {
		t.Errorf("kernel threads should be hidden by default:\n%s", out)
	}
	if !(indexOf(out, "/usr/bin/api") < indexOf(out, "postgres --password")) {
		t.Errorf("the busiest process should come first:\n%s", out)
	}
}

func TestProcessSecretsAreMasked(t *testing.T) {
	m, _ := richModel(t)
	out := view(keys(m, "4"))
	if strings.Contains(out, "hunter2") {
		t.Errorf("a password in a command line reached the screen:\n%s", out)
	}
	mustContain(t, out, "[REDACTED]")
}

func TestMaskProcessesLeavesTheInputAlone(t *testing.T) {
	in := []collector.Process{{PID: 1, Cmdline: "app --password hunter2"}, {PID: 2}}
	out := maskProcesses(in)
	if strings.Contains(out[0].Cmdline, "hunter2") {
		t.Errorf("not masked: %q", out[0].Cmdline)
	}
	if !strings.Contains(in[0].Cmdline, "hunter2") {
		t.Error("the input must not be changed")
	}
	if maskProcesses(nil) != nil {
		t.Error("nothing in, nothing out")
	}
}

func TestProcessSortKeys(t *testing.T) {
	m, _ := richModel(t)
	m = keys(m, "4", "m")
	out := view(m)
	mustContain(t, out, "by memory", "MEMORY▼")
	if !(indexOf(out, "postgres --password") < indexOf(out, "/usr/bin/api")) {
		t.Errorf("by memory, postgres (2 GiB) comes before api:\n%s", out)
	}

	m = keys(m, "p")
	out = view(m)
	mustContain(t, out, "by pid", "PID▲")
	if !(indexOf(out, "/sbin/init") < indexOf(out, "[defunct]") && indexOf(out, "[defunct]") < indexOf(out, "postgres --password")) {
		t.Errorf("by pid should read 1, 99, 1187:\n%s", out)
	}

	m = keys(m, "c")
	mustContain(t, view(m), "by CPU", "CPU%▼")
}

func TestProcessTree(t *testing.T) {
	m, _ := richModel(t)
	m = keys(m, "4", "t")
	out := view(m)
	mustContain(t, out, "Processes · tree", "└ postgres: checkpointer")
	// children follow their parent: init, then 99, 1187 and its child, then 2000
	if !(indexOf(out, "postgres --password") < indexOf(out, "checkpointer") && indexOf(out, "checkpointer") < indexOf(out, "/usr/bin/api")) {
		t.Errorf("the tree is not in parent-then-child order:\n%s", out)
	}
	if strings.Contains(out, "▼") || strings.Contains(out, "▲") {
		t.Error("a tree has no sort order to mark")
	}

	m = keys(m, "t")
	if strings.Contains(view(m), "Processes · tree") {
		t.Error("t again should leave the tree")
	}
}

func TestKernelThreadsToggle(t *testing.T) {
	m, _ := richModel(t)
	m = keys(m, "4", "f")
	mustContain(t, view(m), "with kernel threads", "[kthreadd]")
	m = keys(m, "f")
	if out := view(m); strings.Contains(out, "kthreadd") || strings.Contains(out, "with kernel threads") {
		t.Errorf("f again should hide them:\n%s", out)
	}
}

func TestProcessDetailLine(t *testing.T) {
	m, _ := richModel(t)
	mustContain(t, view(keys(m, "4")), "api · pid 2000 · parent 1 · 6 threads · user app")
	m = keys(m, "4", "down")
	mustContain(t, view(m), "postgres · pid 1187 · parent 1 · 8 threads · user postgres")
}

func TestProcessSelectionFollowsThePid(t *testing.T) {
	m, _ := richModel(t)
	m = keys(m, "4", "down") // postgres (1187) is second by CPU
	if m.procPID != 1187 || m.cursor[tabProcesses] != 1 {
		t.Fatalf("selected pid %d at row %d", m.procPID, m.cursor[tabProcesses])
	}

	// A refresh in which postgres becomes the busiest process.
	r := richReading()
	r.Snapshot.Processes[2].CPUPercent = 95
	m, _ = send(m, readingMsg(r))
	if m.cursor[tabProcesses] != 0 || m.procPID != 1187 {
		t.Errorf("the selection should follow postgres to row 0, got row %d pid %d", m.cursor[tabProcesses], m.procPID)
	}

	// The selected process exits: the cursor stays in range.
	r = richReading()
	r.Snapshot.Processes = r.Snapshot.Processes[:2]
	m, _ = send(m, readingMsg(r))
	if rows := m.processList(); m.cursor[tabProcesses] >= len(rows) && len(rows) > 0 {
		t.Errorf("cursor %d out of range for %d rows", m.cursor[tabProcesses], len(rows))
	}
}

func TestProcessCursorKeysAndSorting(t *testing.T) {
	m, _ := richModel(t)
	m = keys(m, "4", "G")
	rows := m.processList()
	if len(rows) != 5 {
		t.Fatalf("expected 5 visible processes (kernel threads hidden, the zombie shown), got %d", len(rows))
	}
	if m.cursor[tabProcesses] != len(rows)-1 {
		t.Errorf("G should select the last row (%d), cursor = %d", len(rows)-1, m.cursor[tabProcesses])
	}
	m = keys(m, "m") // sorting again keeps the same process selected
	rows = m.processList()
	if rows[m.cursor[tabProcesses]].PID != m.procPID {
		t.Errorf("sorting moved the selection off pid %d", m.procPID)
	}
}

func TestProcessesTabStates(t *testing.T) {
	r := sampleReading() // no process data at all
	m, _ := testModelAt(t, r)
	mustContain(t, view(keys(m, "4")), "no processes")

	r.Snapshot.Errors = map[string]error{"processes": collector.ErrUnavailable}
	m, _ = testModelAt(t, r)
	mustContain(t, view(keys(m, "4")), "only available on Linux")

	r = richReading()
	r.Snapshot.Processes = []collector.Process{{PID: 2, Name: "kthreadd", State: "S"}}
	m, _ = testModelAt(t, r)
	mustContain(t, view(keys(m, "4")), "press f to include kernel threads")
}

func TestProcessTabNeverStartsAnything(t *testing.T) {
	m, f := richModel(t)
	m = keys(m, "4")
	for _, k := range []string{"R", "S", "s", "l", "enter", "x"} {
		if _, cmd := send(m, press(k)); cmd != nil {
			t.Errorf("key %q started something on the Processes tab", k)
		}
	}
	if len(f.ran) != 0 {
		t.Errorf("ran %v", f.ran)
	}
}

// ---- network ---------------------------------------------------------------

func TestNetworkTab(t *testing.T) {
	m, _ := richModel(t)
	out := view(keys(m, "5"))
	mustContain(t, out, "Network · 4 listening · 41 connected", "PROTO", "LISTENING ON", "PROCESS", "REACHABLE FROM",
		"0.0.0.0:80", "nginx (1210)", "other machines", "127.0.0.1:5432", "postgres (1187)", "this machine only",
		"127.0.0.53:53")
	if !(indexOf(out, "0.0.0.0:80") < indexOf(out, "127.0.0.1:5432")) {
		t.Errorf("sockets reachable from other machines should come first:\n%s", out)
	}
	if !strings.Contains(out, " - ") && !strings.Contains(out, "-  ") {
		t.Errorf("a listener with an unknown owner should show a dash:\n%s", out)
	}
}

func TestExposedDatabasePortsAreFlagged(t *testing.T) {
	m, _ := richModel(t)
	mustContain(t, view(keys(m, "5")), "other machines: Redis port!")
	mustContain(t, view(m), "Redis is open to everyone!")
	if !strings.Contains(keys(m, "5").View().Content, "\x1b[1;31m") {
		t.Error("an exposed database port should be drawn in bold red")
	}

	// The same port on loopback is fine.
	r := richReading()
	r.Snapshot.Network.Listeners[2].Address = "127.0.0.1"
	m2, _ := testModelAt(t, r)
	if strings.Contains(view(keys(m2, "5")), "Redis port!") || strings.Contains(view(m2), "open to everyone") {
		t.Error("a loopback database is not exposed")
	}
}

func TestRiskyPortsOnlyCountForTCPOnEveryInterface(t *testing.T) {
	cases := []struct {
		l    collector.Listener
		want bool
	}{
		{collector.Listener{Proto: "tcp", Address: "0.0.0.0", Port: 5432}, true},
		{collector.Listener{Proto: "tcp", Address: "::", Port: 27017}, true},
		{collector.Listener{Proto: "tcp", Address: "10.0.2.15", Port: 6379}, true},
		{collector.Listener{Proto: "tcp", Address: "127.0.0.1", Port: 5432}, false},
		{collector.Listener{Proto: "udp", Address: "0.0.0.0", Port: 5432}, false},
		{collector.Listener{Proto: "tcp", Address: "0.0.0.0", Port: 80}, false},
	}
	for _, c := range cases {
		if _, got := riskyExposed(c.l); got != c.want {
			t.Errorf("riskyExposed(%+v) = %v, want %v", c.l, got, c.want)
		}
	}
}

func TestNetworkFilter(t *testing.T) {
	m, _ := richModel(t)
	m = keys(m, "5", "f")
	out := view(m)
	mustContain(t, out, "reachable only", "0.0.0.0:80")
	if strings.Contains(out, "127.0.0.1:5432") || strings.Contains(out, "127.0.0.53") {
		t.Errorf("loopback listeners should be hidden:\n%s", out)
	}
	m = keys(m, "f")
	mustContain(t, view(m), "127.0.0.1:5432")
}

func TestNetworkTabStates(t *testing.T) {
	m, _ := testModelAt(t, sampleReading())
	mustContain(t, view(keys(m, "5")), "nothing is listening")

	r := sampleReading()
	r.Snapshot.Errors = map[string]error{"network": collector.ErrUnavailable}
	m, _ = testModelAt(t, r)
	mustContain(t, view(keys(m, "5")), "only available on Linux")

	r = richReading()
	r.Snapshot.Network.Listeners = r.Snapshot.Network.Listeners[:1] // only loopback
	m, _ = testModelAt(t, r)
	mustContain(t, view(keys(m, "5", "f")), "nothing is reachable from other machines")
}

// ---- overview --------------------------------------------------------------

func TestOverviewShowsPressureDisksAndTheWiderSummary(t *testing.T) {
	m, _ := richModel(t)
	out := view(m)
	mustContain(t, out,
		"Waiting", "cpu 3%", "memory 12%", "disk 1%",
		"Disks", "/data", "/boot/efi", "inodes 90%",
		"Processes", "6 processes", "1 zombie",
		"Network", "4 listening", "reachable from other machines",
		"Kernel", "1 oom-kill",
	)
}

func TestWideOverviewKeepsDisksUnderSystem(t *testing.T) {
	m, _ := richModel(t)
	m = resize(m, 140, 40)
	out := view(m)
	mustContain(t, out, "Disks", "System", "Findings")
	lines := strings.Split(out, "\n")
	system, disks := -1, -1
	for i, l := range lines {
		if strings.Contains(l, "System") && system < 0 {
			system = i
		}
		if strings.Contains(l, "Disks") && disks < 0 {
			disks = i
		}
	}
	if system < 0 || disks <= system {
		t.Errorf("Disks should sit below System (rows %d and %d):\n%s", system, disks, out)
	}
}

func TestNewFindingsAppearOnTheOverview(t *testing.T) {
	m, _ := richModel(t)
	m = resize(m, 160, 40) // the findings panel is half the width, so make room for long titles
	mustContain(t, view(m),
		"Process postgres was killed by the kernel for lack of memory",
		"Memory pressure", "has used 90% of its inodes")
}

func TestKernelSummaryStates(t *testing.T) {
	m, _ := testModelAt(t, sampleReading())
	mustContain(t, view(m), "no out-of-memory kills, crashes or disk errors since boot")

	r := sampleReading()
	r.Snapshot.Errors = map[string]error{"kernel": collector.ErrUnavailable}
	m, _ = testModelAt(t, r)
	mustContain(t, view(m), "reading them needs access to the journal")

	r = sampleReading()
	r.Snapshot.KernelEvents = []collector.KernelEvent{
		{Time: r.Snapshot.Time, Kind: collector.KernelSegfault, Process: "a"},
		{Time: r.Snapshot.Time, Kind: collector.KernelSegfault, Process: "b"},
		{Time: r.Snapshot.Time, Kind: collector.KernelHungTask, Process: "c"},
	}
	m, _ = testModelAt(t, r)
	mustContain(t, view(m), "2 segfault · 1 hung-task")
	if !strings.Contains(m.View().Content, "\x1b[33m2 segfault") {
		t.Error("crashes alone are a warning (yellow), not an emergency")
	}
}

func TestDiskGaugeShrinksButNeverOverflows(t *testing.T) {
	f := collector.Filesystem{Mount: "/a-very-long-mount-point", TotalBytes: 100 << 30, FreeBytes: 10 << 30, InodesTotal: 100, InodesFree: 1}
	for _, w := range []int{20, 30, 36, 60, 90} {
		line := diskGauge(f, testDetectConfig(), w)
		if n := visibleLen(line); n > w {
			t.Errorf("width %d: line is %d wide: %q", w, n, stripStyles(line))
		}
	}
}

func TestDiskLinesLimitAndSummarise(t *testing.T) {
	r := richReading()
	for i := 0; i < 8; i++ {
		r.Snapshot.Filesystems = append(r.Snapshot.Filesystems, collector.Filesystem{
			Mount: fmt.Sprintf("/mnt/%d", i), TotalBytes: 100 << 30, FreeBytes: 90 << 30,
		})
	}
	m, _ := testModelAt(t, r)
	lines := m.diskLines(40, 5)
	if len(lines) != 5 || !strings.Contains(stripStyles(lines[4]), "… 7 more") {
		t.Errorf("lines = %q", lines)
	}
	if m.diskLines(40, 0) != nil {
		t.Error("no room, no lines")
	}
}

// ---- help and layout -------------------------------------------------------

func TestHelpDescribesTheNewTabs(t *testing.T) {
	m, _ := richModel(t)
	mustContain(t, view(keys(m, "?")), "Processes", "c  m  p", "process tree", "Network", "reach", "tab 6")
}

func TestKeyHintsFollowTheTab(t *testing.T) {
	m, _ := richModel(t)
	for key, want := range map[string]string{"4": "t tree", "5": "f reachable only", "2": "R restart", "1": "tab switch"} {
		mustContain(t, view(keys(m, key)), want)
	}
}

func TestRichDataNeverOverflows(t *testing.T) {
	for _, size := range [][2]int{{40, 20}, {60, 24}, {80, 30}, {100, 40}, {140, 50}} {
		width, height := size[0], size[1]
		m, _ := richModel(t)
		m = resize(m, width, height)

		for _, key := range []string{"1", "2", "3", "4", "5", "6"} {
			screen := keys(m, key)
			out := view(screen)
			if rows := strings.Count(out, "\n") + 1; rows > height {
				t.Errorf("%dx%d tab %s: %d lines", width, height, key, rows)
			}
			for _, line := range strings.Split(out, "\n") {
				if n := utf8.RuneCountInString(line); n > width {
					t.Errorf("%dx%d tab %s: a line is %d wide: %q", width, height, key, n, line)
				}
			}
		}

		tree := keys(m, "4", "t")
		for _, line := range strings.Split(view(tree), "\n") {
			if n := utf8.RuneCountInString(line); n > width {
				t.Errorf("%dx%d tree: a line is %d wide: %q", width, height, n, line)
			}
		}
	}
}

func TestLongProcessListsScroll(t *testing.T) {
	r := richReading()
	for i := 0; i < 200; i++ {
		r.Snapshot.Processes = append(r.Snapshot.Processes, collector.Process{
			PID: 5000 + i, PPID: 1, Name: "worker", Cmdline: fmt.Sprintf("worker --id %03d", i), User: "app", State: "S",
		})
	}
	m, _ := testModelAt(t, r)
	m = resize(m, 100, 24)
	m = keys(m, "4", "p", "G")
	out := view(m)
	mustContain(t, out, "worker --id 199")
	if strings.Contains(out, "/sbin/init") {
		t.Errorf("the top of the list should have scrolled away:\n%s", out)
	}
	if lines := strings.Count(out, "\n") + 1; lines != 24 {
		t.Errorf("view is %d lines in a 24-line window", lines)
	}
}

// ---- safety of what is drawn -------------------------------------------------

func TestHostileProcessAndNetworkTextCannotInjectEscapeCodes(t *testing.T) {
	r := richReading()
	r.Snapshot.Processes = append(r.Snapshot.Processes, collector.Process{
		PID: 7, PPID: 1, Name: "ev\x1b[2Jil", Cmdline: "evil\x1b[2J --x", User: "u\x1b[31m", State: "S\x1b[0m",
	})
	r.Snapshot.Network.Listeners = append(r.Snapshot.Network.Listeners, collector.Listener{
		Proto: "tcp", Address: "0.0.0.0", Port: 9999, PID: 1, Process: "n\x1b[2Jc",
	})
	r.Snapshot.Filesystems[1].Mount = "/da\x1b[2Jta"
	r.Snapshot.KernelEvents[0].Process = "pg\x1b[2J"
	m, _ := testModelAt(t, r)

	screens := map[string]Model{
		"overview":  m,
		"processes": keys(m, "4", "f"),
		"tree":      keys(m, "4", "t", "f"),
		"network":   keys(m, "5"),
		"wide":      resize(m, 140, 50),
	}
	for name, s := range screens {
		if strings.Contains(view(s), "\x1b") {
			t.Errorf("%s: an escape character from machine data reached the screen: %q", name, view(s))
		}
	}
}

func TestBytesText(t *testing.T) {
	tests := map[uint64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 5 << 20: "5.0 MiB", 3 << 30: "3.0 GiB", 2 << 40: "2.0 TiB"}
	for n, want := range tests {
		if got := bytesText(n); got != want {
			t.Errorf("bytesText(%d) = %q, want %q", n, got, want)
		}
	}
}
