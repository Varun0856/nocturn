package demo

import (
	"math"
	"time"

	"github.com/Varun0856/nocturn/internal/collector"
)

const (
	megabyte = 1 << 20
	gigabyte = 1 << 30
)

// oomTime is when the kernel killed postgres: shortly before the demo began.
func (w *World) oomTime() time.Time { return w.start.Add(-14 * time.Minute) }

// wave is a smooth value between 0 and amp, repeating about every 6.3*period seconds.
func wave(t, period, amp float64) float64 { return amp * (1 + math.Sin(t/period)) / 2 }

// #nosec G101 -- Fake credentials used only in simulated demo process output.
const apiCommand = "/usr/bin/api --listen :8080 --db-url postgres://app:s3cr3t-demo@postgres:5432/app"

// processes is the pretend process list. The crash-looping api shows up as a
// process that keeps getting a new pid, and its command line carries a
// password, which the dashboard masks. The caller holds the lock.
func (w *World) processes(t float64) []collector.Process {
	api := w.container("api")
	ps := []collector.Process{
		{PID: 1, PPID: 0, Name: "systemd", Cmdline: "/sbin/init", User: "root", State: "S", Threads: 1, RSSBytes: 14 * megabyte},
		{PID: 2, PPID: 0, Name: "kthreadd", User: "root", State: "S", Threads: 1},
		{PID: 410, PPID: 1, Name: "systemd-journal", Cmdline: "/lib/systemd/systemd-journald", User: "root", State: "S", Threads: 1, RSSBytes: 48 * megabyte, CPUPercent: wave(t, 11, 1.5)},
		{PID: 655, PPID: 1, Name: "chronyd", Cmdline: "/usr/sbin/chronyd -F 2", User: "chrony", State: "S", Threads: 1, RSSBytes: 6 * megabyte},
		{PID: 702, PPID: 1, Name: "dockerd", Cmdline: "/usr/bin/dockerd -H fd://", User: "root", State: "S", Threads: 24, RSSBytes: 130 * megabyte, CPUPercent: 2 + wave(t, 7, 6)},
		{PID: 790, PPID: 1, Name: "sshd", Cmdline: "sshd: /usr/sbin/sshd -D [listener]", User: "root", State: "S", Threads: 1, RSSBytes: 9 * megabyte},
		{PID: 800, PPID: 1, Name: "cron", Cmdline: "/usr/sbin/cron -f", User: "root", State: "S", Threads: 1, RSSBytes: 3 * megabyte},
		{PID: 1033, PPID: 1, Name: "redis-server", Cmdline: "redis-server *:6379", User: "redis", State: "S", Threads: 4, RSSBytes: 42 * megabyte, CPUPercent: wave(t, 8, 2)},
	}

	if w.unit("apache2.service").active == "active" {
		ps = append(ps,
			collector.Process{PID: 912, PPID: 1, Name: "apache2", Cmdline: "/usr/sbin/apache2 -k start", User: "root", State: "S", Threads: 1, RSSBytes: 22 * megabyte},
			collector.Process{PID: 931, PPID: 912, Name: "apache2", Cmdline: "/usr/sbin/apache2 -k start", User: "www-data", State: "S", Threads: 27, RSSBytes: 18 * megabyte, CPUPercent: wave(t, 5, 1)},
			collector.Process{PID: 932, PPID: 912, Name: "apache2", Cmdline: "/usr/sbin/apache2 -k start", User: "www-data", State: "S", Threads: 27, RSSBytes: 18 * megabyte},
		)
	}
	if w.unit("nginx.service").active == "active" {
		ps = append(ps,
			collector.Process{PID: 2250, PPID: 1, Name: "nginx", Cmdline: "nginx: master process /usr/sbin/nginx", User: "root", State: "S", Threads: 1, RSSBytes: 8 * megabyte},
			collector.Process{PID: 2251, PPID: 2250, Name: "nginx", Cmdline: "nginx: worker process", User: "www-data", State: "S", Threads: 1, RSSBytes: 12 * megabyte, CPUPercent: wave(t, 4, 2)},
		)
	}
	if w.container("postgres").state == "running" {
		ps = append(ps,
			collector.Process{PID: 3100, PPID: 1, Name: "postgres", Cmdline: "postgres -c max_connections=200", User: "postgres", State: "S", Threads: 1, RSSBytes: 1200 * megabyte, CPUPercent: 3 + wave(t, 6, 5)},
			collector.Process{PID: 3101, PPID: 3100, Name: "postgres", Cmdline: "postgres: checkpointer", User: "postgres", State: "S", Threads: 1, RSSBytes: 120 * megabyte},
			collector.Process{PID: 3102, PPID: 3100, Name: "postgres", Cmdline: "postgres: walwriter", User: "postgres", State: "S", Threads: 1, RSSBytes: 90 * megabyte},
		)
	}
	if api.state == "restarting" {
		// A program that keeps starting, failing and starting again.
		ps = append(ps, collector.Process{
			PID: 4000 + int(t/3)%900, PPID: 1, Name: "api", Cmdline: apiCommand, User: "app", State: "R",
			Threads: 6, RSSBytes: 85 * megabyte, CPUPercent: 24 + wave(t, 3, 14),
		})
	} else {
		ps = append(ps, collector.Process{
			PID: 4100, PPID: 1, Name: "api", Cmdline: apiCommand, User: "app", State: "S",
			Threads: 12, RSSBytes: 160 * megabyte, CPUPercent: 3 + wave(t, 5, 4),
		})
	}
	return ps
}

// network is the pretend socket table. Docker publishes postgres on every
// interface, which the dashboard flags once the database is running again.
func (w *World) network(t float64) collector.Network {
	var listeners []collector.Listener
	add := func(proto, addr string, port, pid int, name string) {
		listeners = append(listeners, collector.Listener{Proto: proto, Address: addr, Port: port, PID: pid, Process: name})
	}
	add("tcp", "0.0.0.0", 22, 790, "sshd")
	if w.unit("apache2.service").active == "active" {
		add("tcp", "0.0.0.0", 80, 912, "apache2")
	}
	if w.unit("nginx.service").active == "active" {
		add("tcp", "0.0.0.0", 80, 2250, "nginx")
	}
	add("tcp", "127.0.0.1", 6379, 1033, "redis-server")
	if w.container("postgres").state == "running" {
		add("tcp", "0.0.0.0", 5432, 3099, "docker-proxy")
	}
	add("udp", "127.0.0.1", 323, 655, "chronyd")

	tcp := 0
	for _, l := range listeners {
		if l.Proto == "tcp" {
			tcp++
		}
	}
	return collector.Network{
		Listeners: listeners,
		TCP: map[string]int{
			"LISTEN":      tcp,
			"ESTABLISHED": 38 + int(8*math.Sin(t/9)),
			"TIME_WAIT":   11 + int(4*math.Sin(t/5)),
			"CLOSE_WAIT":  1,
		},
	}
}

func (w *World) filesystems() []collector.Filesystem {
	return []collector.Filesystem{
		{Mount: "/", Device: "/dev/nvme0n1p2", Type: "ext4", TotalBytes: 200 * gigabyte, FreeBytes: 24 * gigabyte, InodesTotal: 13_000_000, InodesFree: 9_100_000},
		{Mount: "/boot/efi", Device: "/dev/nvme0n1p1", Type: "vfat", TotalBytes: 512 * megabyte, FreeBytes: 450 * megabyte},
		{Mount: "/data", Device: "/dev/sdb1", Type: "xfs", TotalBytes: 1000 * gigabyte, FreeBytes: 290 * gigabyte, InodesTotal: 100_000_000, InodesFree: 61_000_000},
	}
}

// pressure stays well below every threshold, so it never adds a finding.
func (w *World) pressure(t float64) collector.Pressure {
	cpu := 3 + wave(t, 5, 5)
	if w.container("api").state == "restarting" {
		cpu += 4
	}
	return collector.Pressure{
		CPUSome: cpu, MemorySome: 1 + wave(t, 13, 3), MemoryFull: 0.3,
		IOSome: 0.5 + wave(t, 9, 2.5), IOFull: 0.1,
	}
}

// kernelEvents holds the evidence behind the story: the kernel killed postgres.
func (w *World) kernelEvents() []collector.KernelEvent {
	return []collector.KernelEvent{{
		Time: w.oomTime(), Kind: collector.KernelOOM, Process: "postgres", PID: 1187,
		Detail: "Out of memory: Killed process 1187 (postgres) total-vm:4398004kB, anon-rss:3961212kB, file-rss:0kB, shmem-rss:0kB",
	}}
}
