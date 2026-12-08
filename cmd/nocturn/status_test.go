package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Varun0856/nocturn/internal/collector"
)

func richSnapshot() collector.Snapshot {
	snap := sampleSnapshot()
	snap.HavePressure = true
	snap.Pressure = collector.Pressure{CPUSome: 3, MemorySome: 12, MemoryFull: 4, IOSome: 1}
	snap.Filesystems = []collector.Filesystem{
		{Mount: "/", Device: "/dev/nvme0n1p2", Type: "ext4", TotalBytes: 100 << 30, FreeBytes: 40 << 30, InodesTotal: 1000, InodesFree: 100},
		{Mount: "/data", Device: "/dev/sdb1", Type: "xfs", TotalBytes: 500 << 30, FreeBytes: 100 << 30},
	}
	snap.Processes = []collector.Process{
		{PID: 1187, PPID: 1, Name: "postgres", Cmdline: "postgres --password hunter2 -D /data", User: "postgres", State: "S", CPUPercent: 45.2, RSSBytes: 2 << 30},
		{PID: 1, Name: "systemd", Cmdline: "/sbin/init", User: "root", State: "S", RSSBytes: 10 << 20},
		{PID: 99, PPID: 1, Name: "defunct", State: "Z"},
	}
	snap.Network = collector.Network{
		Listeners: []collector.Listener{
			{Proto: "tcp", Address: "0.0.0.0", Port: 80, PID: 1210, Process: "nginx"},
			{Proto: "tcp", Address: "127.0.0.1", Port: 5432},
		},
		TCP: map[string]int{"ESTABLISHED": 41, "TIME_WAIT": 3, "LISTEN": 2},
	}
	snap.KernelEvents = []collector.KernelEvent{
		{Time: time.Date(2026, 12, 6, 10, 41, 58, 0, time.UTC), Kind: collector.KernelOOM, Process: "postgres", PID: 1187},
	}
	return snap
}

func TestPrintStatusShowsTheWiderData(t *testing.T) {
	var out bytes.Buffer
	cpu := 12.0
	printStatus(&out, richSnapshot(), &cpu)
	s := out.String()

	for _, want := range []string{
		"waiting   cpu 3%  memory 12%  disk 1%",
		"filesystems", "/data", "xfs", "of inodes",
		"processes  3 total, 1 zombie", "busiest", "biggest in memory", "postgres", "45.2",
		"network", "0.0.0.0:80", "nginx (1210)", "reachable from other machines", "127.0.0.1:5432", "local only",
		"tcp connections: 41 ESTABLISHED, 3 TIME_WAIT, 2 LISTEN",
		"kernel", "oom-kill", "postgres (pid 1187)",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("status is missing %q:\n%s", want, s)
		}
	}
}

func TestPrintStatusSaysWhenTheKernelLogIsQuiet(t *testing.T) {
	var out bytes.Buffer
	printStatus(&out, sampleSnapshot(), nil)
	if !strings.Contains(out.String(), "no out-of-memory kills, crashes or disk errors since boot") {
		t.Errorf("status:\n%s", out.String())
	}
}

func TestPrintStatusExplainsMissingSources(t *testing.T) {
	snap := sampleSnapshot()
	snap.Errors = map[string]error{
		"kernel":      errors.New("kernel messages: needs the systemd-journal group"),
		"processes":   errors.New("processes: boom"),
		"network":     errors.New("network: boom"),
		"filesystems": errors.New("filesystems: boom"),
	}
	var out bytes.Buffer
	printStatus(&out, snap, nil)
	for _, want := range []string{"systemd-journal group", "processes: boom", "network: boom", "filesystems: boom"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("status is missing %q:\n%s", want, out.String())
		}
	}
}

func TestPrintStatusStripsControlCharactersFromTheNewData(t *testing.T) {
	snap := richSnapshot()
	snap.Processes[0].Cmdline = "evil\x1b[2J"
	snap.Processes[0].User = "u\x1b[31m"
	snap.Filesystems[1].Mount = "/da\x1b[2Jta"
	snap.Network.Listeners[0].Process = "ng\x1b[2Jinx"
	snap.KernelEvents[0].Process = "pg\x1b[2J"

	var out bytes.Buffer
	printStatus(&out, snap, nil)
	if strings.Contains(out.String(), "\x1b") {
		t.Errorf("an escape character from machine data reached the terminal: %q", out.String())
	}
}

func TestStatusJSONIncludesTheWiderData(t *testing.T) {
	cpu := 12.0
	data, err := json.Marshal(buildStatus(richSnapshot(), &cpu))
	if err != nil {
		t.Fatal(err)
	}
	var got jsonStatus
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}

	if got.Pressure == nil || got.Pressure.MemorySome != 12 || got.Pressure.MemoryFull != 4 {
		t.Errorf("pressure = %+v", got.Pressure)
	}
	if len(got.Filesystems) != 2 || got.Filesystems[0].InodesUsedPercent != 90 {
		t.Errorf("filesystems = %+v", got.Filesystems)
	}
	if got.Processes == nil || got.Processes.Total != 3 || got.Processes.Zombies != 1 || got.Processes.TopCPU[0].PID != 1187 {
		t.Errorf("processes = %+v", got.Processes)
	}
	if got.Network == nil || len(got.Network.Listeners) != 2 || !got.Network.Listeners[0].Exposed || got.Network.Listeners[1].Exposed {
		t.Errorf("network = %+v", got.Network)
	}
	if got.Network.TCPStates["ESTABLISHED"] != 41 {
		t.Errorf("tcp states = %v", got.Network.TCPStates)
	}
	if len(got.Kernel) != 1 || got.Kernel[0].Kind != "oom-kill" || got.Kernel[0].PID != 1187 {
		t.Errorf("kernel = %+v", got.Kernel)
	}
}

// Command lines carry passwords. JSON output ends up in logs and dashboards.
func TestStatusJSONMasksSecretsInCommandLines(t *testing.T) {
	data, _ := json.Marshal(buildStatus(richSnapshot(), nil))
	if strings.Contains(string(data), "hunter2") {
		t.Errorf("a password in a command line reached the JSON output:\n%s", data)
	}
	if !strings.Contains(string(data), "REDACTED") {
		t.Errorf("expected the secret to be masked, not dropped:\n%s", data)
	}
}

func TestStatusJSONOmitsWhatWasNotCollected(t *testing.T) {
	data, _ := json.Marshal(buildStatus(sampleSnapshot(), nil))
	for _, key := range []string{`"pressure"`, `"filesystems"`, `"processes"`, `"network"`, `"kernel_events"`} {
		if strings.Contains(string(data), key) {
			t.Errorf("%s should be left out when nothing was collected:\n%s", key, data)
		}
	}
}
