package detector

import (
	"errors"
	"testing"
	"time"

	"github.com/Varun0856/nocturn/internal/collector"
)

func byID(t *testing.T, got []Finding) map[string]Finding {
	t.Helper()
	m := map[string]Finding{}
	for _, f := range got {
		m[f.ID] = f
	}
	return m
}

func TestDefaultConfigEnablesTheWiderRules(t *testing.T) {
	c := DefaultConfig()
	if c.InodeWarn == 0 || c.PSIMemWarn == 0 || c.ProcMemWarn == 0 || c.ZombieWarn == 0 ||
		c.CloseWaitWarn == 0 || c.SynRecvWarn == 0 || c.KernelWindow == 0 {
		t.Errorf("a new rule is off by default: %+v", c)
	}
}

func TestFilesystemFindings(t *testing.T) {
	snap := healthy()
	snap.Filesystems = []collector.Filesystem{
		{Mount: "/", Device: "/dev/a", Type: "ext4", TotalBytes: 1000, FreeBytes: 10, InodesTotal: 1000, InodesFree: 500},    // 99% full, but "disk" covers /
		{Mount: "/data", Device: "/dev/b", Type: "xfs", TotalBytes: 1000, FreeBytes: 100},                                    // 90%: warning
		{Mount: "/var", Device: "/dev/c", Type: "ext4", TotalBytes: 1000, FreeBytes: 20},                                     // 98%: critical
		{Mount: "/srv", Device: "/dev/d", Type: "ext4", TotalBytes: 1000, FreeBytes: 900, InodesTotal: 1000, InodesFree: 50}, // 95% of inodes
		{Mount: "/mnt", Device: "/dev/e", Type: "ext4", TotalBytes: 1000, FreeBytes: 900, InodesTotal: 1000, InodesFree: 10}, // 99% of inodes
		{Mount: "/ok", Device: "/dev/f", Type: "ext4", TotalBytes: 1000, FreeBytes: 900, InodesTotal: 1000, InodesFree: 900},
	}
	got := byID(t, Detect(snap, testConfig()))

	if _, has := got["disk:/"]; has {
		t.Error("the root filesystem is reported as \"disk\", not twice")
	}
	if got["disk:/data"].Severity != Warning || got["disk:/var"].Severity != Critical {
		t.Errorf("disk findings = %+v / %+v", got["disk:/data"], got["disk:/var"])
	}
	if got["inodes:/srv"].Severity != Warning || got["inodes:/mnt"].Severity != Critical {
		t.Errorf("inode findings = %+v / %+v", got["inodes:/srv"], got["inodes:/mnt"])
	}
	if _, has := got["inodes:/"]; has {
		t.Error("half the inodes used is fine")
	}
	if _, has := got["disk:/ok"]; has {
		t.Error("a healthy filesystem raised a finding")
	}
	if len(got) != 4 {
		t.Errorf("got %d findings: %v", len(got), got)
	}
}

func TestFilesystemFindingsStopWhenTheSourceFailed(t *testing.T) {
	snap := healthy()
	snap.Filesystems = []collector.Filesystem{{Mount: "/data", TotalBytes: 1000, FreeBytes: 10}}
	snap.Errors["filesystems"] = errBoom
	if got := Detect(snap, testConfig()); len(got) != 1 || got[0].ID != "collector:filesystems" {
		t.Fatalf("got %+v", got)
	}
}

func TestPressureFindings(t *testing.T) {
	snap := healthy()
	snap.HavePressure = true
	snap.Pressure = collector.Pressure{MemorySome: 35, MemoryFull: 12, IOSome: 25, CPUSome: 50}
	got := byID(t, Detect(snap, testConfig()))

	if got["pressure-memory"].Severity != Critical || got["pressure-io"].Severity != Warning || got["pressure-cpu"].Severity != Warning {
		t.Errorf("findings = %+v", got)
	}
	if !contains(got["pressure-memory"].Detail, "every task was stalled 12%") {
		t.Errorf("detail = %q", got["pressure-memory"].Detail)
	}
}

func TestPressureBelowTheThresholdsIsQuiet(t *testing.T) {
	snap := healthy()
	snap.HavePressure = true
	snap.Pressure = collector.Pressure{MemorySome: 9, IOSome: 19, CPUSome: 39}
	if got := Detect(snap, testConfig()); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestPressureIsIgnoredWhenUnknown(t *testing.T) {
	snap := healthy()
	snap.Pressure = collector.Pressure{MemorySome: 90} // HavePressure is false: this is not real data
	if got := Detect(snap, testConfig()); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestZombies(t *testing.T) {
	snap := healthy()
	snap.Processes = []collector.Process{{PID: 1, Name: "supervisord", State: "S"}}
	for i := 0; i < 12; i++ {
		snap.Processes = append(snap.Processes, collector.Process{PID: 100 + i, PPID: 1, Name: "child", State: "Z"})
	}
	f := byID(t, Detect(snap, testConfig()))["zombies"]
	if f.Severity != Warning || !contains(f.Title, "12 zombie") || !contains(f.Detail, "supervisord (12)") {
		t.Errorf("finding = %+v", f)
	}

	snap.Processes = snap.Processes[:10] // 9 zombies
	if _, has := byID(t, Detect(snap, testConfig()))["zombies"]; has {
		t.Error("nine zombies are below the threshold")
	}
}

func TestProcessMemory(t *testing.T) {
	snap := healthy()
	snap.System.MemTotal = 8 << 30
	snap.Processes = []collector.Process{
		{PID: 1, Name: "small", RSSBytes: 1 << 30},
		{PID: 2, Name: "big", User: "app", RSSBytes: 5 << 30},       // 62%
		{PID: 3, Name: "huge", User: "postgres", RSSBytes: 6 << 30}, // 75%
	}
	got := byID(t, Detect(snap, testConfig()))

	if got["process-memory:big:2"].Severity != Warning || got["process-memory:huge:3"].Severity != Critical {
		t.Errorf("findings = %+v", got)
	}
	if _, has := got["process-memory:small:1"]; has {
		t.Error("a small process raised a finding")
	}
	if !contains(got["process-memory:huge:3"].Detail, "run by postgres") {
		t.Errorf("detail = %q", got["process-memory:huge:3"].Detail)
	}

	snap.System.MemTotal = 0
	if got := byID(t, Detect(snap, testConfig())); len(got) != 0 {
		t.Errorf("without a memory total nothing can be judged: %v", got)
	}
}

func TestTCPStateFindings(t *testing.T) {
	snap := healthy()
	snap.Network = collector.Network{TCP: map[string]int{"CLOSE_WAIT": 150, "SYN_RECV": 200, "ESTABLISHED": 5000}}
	got := byID(t, Detect(snap, testConfig()))
	if got["tcp-close-wait"].Severity != Warning || got["tcp-syn-recv"].Severity != Warning {
		t.Errorf("findings = %+v", got)
	}

	snap.Network.TCP = map[string]int{"CLOSE_WAIT": 99, "SYN_RECV": 99}
	if got := Detect(snap, testConfig()); len(got) != 0 {
		t.Errorf("below the thresholds: %+v", got)
	}
}

func TestKernelFindings(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	snap := healthy()
	snap.Time = now
	snap.KernelEvents = []collector.KernelEvent{
		{Time: now.Add(-14 * time.Minute), Kind: collector.KernelOOM, Process: "postgres", PID: 1187},
		{Time: now.Add(-3 * time.Hour), Kind: collector.KernelOOM, Process: "java", CgroupLimit: true},
		{Time: now.Add(-2 * time.Hour), Kind: collector.KernelSegfault, Process: "api"},
		{Time: now.Add(-90 * time.Minute), Kind: collector.KernelSegfault, Process: "api"},
		{Time: now.Add(-time.Hour), Kind: collector.KernelHungTask, Process: "jbd2/sda1-8"},
		{Time: now.Add(-30 * time.Minute), Kind: collector.KernelIOError, Process: "sda"},
		{Time: now.Add(-30 * time.Hour), Kind: collector.KernelOOM, Process: "ancient"}, // too old to count
	}
	got := byID(t, Detect(snap, testConfig()))

	if len(got) != 5 {
		t.Fatalf("got %d findings: %v", len(got), got)
	}
	oom := got["kernel-oom:postgres"]
	if oom.Severity != Critical || !contains(oom.Title, "postgres was killed by the kernel") ||
		!contains(oom.Detail, "14 minutes ago") || !contains(oom.Detail, "ran out of memory") {
		t.Errorf("oom = %+v", oom)
	}
	if java := got["kernel-oom:java"]; !contains(java.Detail, "limit of its container") {
		t.Errorf("a cgroup kill should say so: %+v", java)
	}
	if seg := got["kernel-segfault:api"]; seg.Severity != Warning || !contains(seg.Title, "(2 times)") || !contains(seg.Detail, "90 minutes ago") {
		t.Errorf("segfault = %+v (should be grouped, with the newest time)", seg)
	}
	if got["kernel-hung-task:jbd2/sda1-8"].Severity != Warning || got["kernel-io-error:sda"].Severity != Critical {
		t.Errorf("findings = %+v", got)
	}
	if _, has := got["kernel-oom:ancient"]; has {
		t.Error("an event older than the window must be ignored")
	}
}

func TestKernelFindingsRespectTheWindowSetting(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	snap := healthy()
	snap.Time = now
	snap.KernelEvents = []collector.KernelEvent{{Time: now.Add(-time.Hour), Kind: collector.KernelOOM, Process: "x"}}

	cfg := testConfig()
	cfg.KernelWindow = 30 * time.Minute
	if got := Detect(snap, cfg); len(got) != 0 {
		t.Errorf("a one-hour-old event is outside a 30-minute window: %+v", got)
	}
	cfg.KernelWindow = 0
	snap.KernelEvents[0].Time = now
	if got := Detect(snap, cfg); len(got) != 0 {
		t.Errorf("a zero window turns the rule off: %+v", got)
	}
}

func TestKernelFindingsWithoutASnapshotTime(t *testing.T) {
	snap := healthy() // Time is zero
	snap.KernelEvents = []collector.KernelEvent{{Time: time.Now().Add(-time.Minute), Kind: collector.KernelOOM}}
	got := byID(t, Detect(snap, testConfig()))
	if f, ok := got["kernel-oom:unknown"]; !ok || f.Severity != Critical {
		t.Errorf("findings = %+v", got)
	}
}

func TestAgoText(t *testing.T) {
	tests := map[time.Duration]string{
		10 * time.Second: "just now",
		14 * time.Minute: "14 minutes ago",
		5 * time.Hour:    "5 hours ago",
		72 * time.Hour:   "3 days ago",
	}
	for d, want := range tests {
		if got := agoText(d); got != want {
			t.Errorf("agoText(%v) = %q, want %q", d, got, want)
		}
	}
}

var errBoom = errors.New("boom")
