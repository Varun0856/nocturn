package collector

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const kernelLog = `2026-12-06T10:41:58+0000 web kernel: postgres invoked oom-killer: gfp_mask=0x140cca(GFP_HIGHUSER_MOVABLE|__GFP_COMP), order=0, oom_score_adj=0
2026-12-06T10:41:58+0000 web kernel: oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),cpuset=/,mems_allowed=0,global_oom,task_memcg=/system.slice/docker-abc.scope,task=postgres,pid=1187,uid=999
2026-12-06T10:41:58+0000 web kernel: Out of memory: Killed process 1187 (postgres) total-vm:1048576kB, anon-rss:900000kB, file-rss:0kB, shmem-rss:0kB, UID:999 pgtables:2000kB oom_score_adj:0
2026-12-06T10:41:59+0000 web kernel: oom_reaper: reaped process 1187 (postgres), now anon-rss:0kB, file-rss:0kB, shmem-rss:0kB
2026-12-06T10:50:01+0000 web kernel: Memory cgroup out of memory: Killed process 2200 (java) total-vm:4194304kB, anon-rss:2097152kB, file-rss:0kB
2026-12-06T11:00:00+0000 web kernel: api[3301]: segfault at 0 ip 00007f3a sp 00007ffe error 4 in libc.so.6[7f3a+1c0000]
2026-12-06T11:05:00+0000 web kernel: INFO: task jbd2/sda1-8:312 blocked for more than 120 seconds.
2026-12-06T11:06:00+0000 web kernel: blk_update_request: I/O error, dev sda, sector 2048 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 0
2026-12-06T11:07:00+0000 web kernel: EXT4-fs error (device sda1): ext4_find_entry:1455: inode #2: comm ls: reading directory lblock 0
2026-12-06T11:08:00+0000 web sshd[99]: this is not a kernel line
2026-12-06T11:09:00+0000 web kernel: usb 1-1: new high-speed USB device number 5
not-a-time web kernel: Out of memory: Killed process 5 (ghost) total-vm:1kB
`

func TestParseKernelLog(t *testing.T) {
	events := parseKernelLog(kernelLog)
	type want struct {
		kind, process string
		pid           int
		cgroup        bool
	}
	expected := []want{
		{KernelOOM, "postgres", 1187, false},
		{KernelOOM, "java", 2200, true},
		{KernelSegfault, "api", 3301, false},
		{KernelHungTask, "jbd2/sda1-8", 312, false},
		{KernelIOError, "sda", 0, false},
		{KernelIOError, "sda1", 0, false},
	}
	if len(events) != len(expected) {
		t.Fatalf("got %d events: %+v", len(events), events)
	}
	for i, w := range expected {
		e := events[i]
		if e.Kind != w.kind || e.Process != w.process || e.PID != w.pid || e.CgroupLimit != w.cgroup {
			t.Errorf("event %d = %+v, want %+v", i, e, w)
		}
	}
	if want := time.Date(2026, 12, 6, 10, 41, 58, 0, time.UTC); !events[0].Time.Equal(want) {
		t.Errorf("time = %v, want %v", events[0].Time, want)
	}
	if !strings.Contains(events[0].Detail, "Killed process 1187") {
		t.Errorf("detail = %q", events[0].Detail)
	}
}

func TestADuplicateKillIsCountedOnce(t *testing.T) {
	log := `2026-12-06T10:00:00+0000 web kernel: Out of memory: Killed process 77 (app) total-vm:1kB
2026-12-06T10:00:02+0000 web kernel: Memory cgroup out of memory: Killed process 77 (app) total-vm:1kB
2026-12-06T10:30:00+0000 web kernel: Out of memory: Killed process 77 (app) total-vm:1kB
`
	if events := parseKernelLog(log); len(events) != 2 {
		t.Fatalf("got %d events, want 2 (the second line is the same kill, the third is a new one)", len(events))
	}
}

func TestKernelLinesAreCleaned(t *testing.T) {
	log := "2026-12-06T10:00:00+0000 web kernel: Out of memory: Killed process 9 (bad\x1b[2Jname) total-vm:1kB\n"
	events := parseKernelLog(log)
	if len(events) != 1 {
		t.Fatalf("got %+v", events)
	}
	if strings.ContainsAny(events[0].Process+events[0].Detail, "\x1b") {
		t.Errorf("an escape character survived: %+v", events[0])
	}
}

func TestParseJournalTime(t *testing.T) {
	for _, s := range []string{"2026-12-06T10:41:58+0000", "2026-12-06T10:41:58.123456+0000", "2026-12-06T10:41:58+00:00", "2026-12-06T10:41:58Z"} {
		if _, ok := parseJournalTime(s); !ok {
			t.Errorf("%q should parse", s)
		}
	}
	if _, ok := parseJournalTime("Dec 06 10:41:58"); ok {
		t.Error("the old syslog format should not parse")
	}
}

func TestKernelCollectorAsksForTheBootLog(t *testing.T) {
	r := &FakeRunner{Outputs: map[string]string{kernelCommand: kernelLog}}
	events, err := NewKernelCollector(r).Collect(context.Background())
	if err != nil || len(events) != 6 {
		t.Fatalf("got %d events, %v", len(events), err)
	}
	if len(r.Calls) != 1 || r.Calls[0] != kernelCommand {
		t.Errorf("calls = %v", r.Calls)
	}
}

func TestKernelAnswersAreReusedForAWhile(t *testing.T) {
	clock := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	r := &FakeRunner{Outputs: map[string]string{kernelCommand: kernelLog}}
	k := NewKernelCollector(r)
	k.Now = func() time.Time { return clock }

	for i := 0; i < 3; i++ {
		if _, err := k.Collect(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(r.Calls) != 1 {
		t.Fatalf("the journal was read %d times, want 1", len(r.Calls))
	}

	clock = clock.Add(time.Minute)
	if _, err := k.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(r.Calls) != 2 {
		t.Errorf("after the TTL the journal should be read again, calls = %d", len(r.Calls))
	}
}

func TestKernelCollectorReturnsACopy(t *testing.T) {
	r := &FakeRunner{Outputs: map[string]string{kernelCommand: kernelLog}}
	k := NewKernelCollector(r)
	first, _ := k.Collect(context.Background())
	first[0].Process = "tampered"
	second, _ := k.Collect(context.Background())
	if second[0].Process == "tampered" {
		t.Error("callers must not be able to change the cached events")
	}
}

func TestKernelCollectorWhenItCannotRead(t *testing.T) {
	tests := map[string]struct {
		runner  *FakeRunner
		unavail bool
	}{
		"nothing returned": {&FakeRunner{Outputs: map[string]string{kernelCommand: "\n"}}, true},
		"not installed":    {&FakeRunner{Errors: map[string]error{kernelCommand: fmt.Errorf("run: %w", exec.ErrNotFound)}}, true},
		"other failure":    {&FakeRunner{Errors: map[string]error{kernelCommand: errors.New("exit status 1")}}, false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := NewKernelCollector(tt.runner).Collect(context.Background())
			if err == nil || errors.Is(err, ErrUnavailable) != tt.unavail {
				t.Errorf("err = %v, want unavailable=%v", err, tt.unavail)
			}
		})
	}
}
