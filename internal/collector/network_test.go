package collector

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

const tcpTable = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
  0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22481 1 0000000000000000 100 0 0 10 0
  1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 22490 1 0000000000000000 100 0 0 10 0
  2: 0F02000A:0050 0A02000A:C350 01 00000000:00000000 00:00000000 00000000     0        0 30001 1 0000000000000000 20 4 30 10 -1
  3: 0F02000A:0050 0B02000A:C351 06 00000000:00000000 00:00000000 00000000     0        0 0 1 0000000000000000 20 4 30 10 -1
  4: 0F02000A:0050 0C02000A:C352 08 00000000:00000000 00:00000000 00000000     0        0 30002 1 0000000000000000 20 4 30 10 -1
`

const tcp6Table = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
  0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 40001 1 0000000000000000 100 0 0 10 0
  1: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 40002 1 0000000000000000 100 0 0 10 0
`

const udpTable = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  0: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   193        0 50001 2 0000000000000000 0
  1: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 50002 2 0000000000000000 0
  2: 0F02000A:E1AB 0A02000A:0035 01 00000000:00000000 00:00000000 00000000  1000        0 50003 2 0000000000000000 0
`

func writeNet(t *testing.T, root string, tables map[string]string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range tables {
		if err := os.WriteFile(filepath.Join(root, "net", name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// ownSocket makes a fake process that holds a socket with the given inode.
func ownSocket(t *testing.T, root string, pid int, comm string, inode string) {
	t.Helper()
	fdDir := filepath.Join(root, strconv.Itoa(pid), "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:["+inode+"]", filepath.Join(fdDir, "3")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, strconv.Itoa(pid), "comm"), []byte(comm+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestNetworkListenersAndStates(t *testing.T) {
	root := t.TempDir()
	writeNet(t, root, map[string]string{"tcp": tcpTable, "tcp6": tcp6Table, "udp": udpTable})
	ownSocket(t, root, 1210, "nginx", "22481")
	ownSocket(t, root, 1187, "postgres", "22490")

	got, err := (&NetworkCollector{ProcDir: root}).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	type want struct {
		proto, addr string
		port        int
		process     string
		exposed     bool
	}
	expected := []want{
		{"tcp", "::", 22, "", true},
		{"udp", "127.0.0.1", 53, "", false},
		{"udp", "0.0.0.0", 68, "", true},
		{"tcp", "0.0.0.0", 80, "nginx", true},
		{"tcp", "127.0.0.1", 5432, "postgres", false},
		{"tcp", "::1", 8080, "", false},
	}
	if len(got.Listeners) != len(expected) {
		t.Fatalf("got %d listeners: %+v", len(got.Listeners), got.Listeners)
	}
	for i, w := range expected {
		l := got.Listeners[i]
		if l.Proto != w.proto || l.Address != w.addr || l.Port != w.port || l.Process != w.process || l.Exposed() != w.exposed {
			t.Errorf("listener %d = %+v (exposed %v), want %+v", i, l, l.Exposed(), w)
		}
	}
	if got.Listeners[3].PID != 1210 {
		t.Errorf("nginx pid = %d", got.Listeners[3].PID)
	}

	wantStates := map[string]int{"LISTEN": 4, "ESTABLISHED": 1, "TIME_WAIT": 1, "CLOSE_WAIT": 1}
	for state, n := range wantStates {
		if got.TCP[state] != n {
			t.Errorf("TCP[%s] = %d, want %d (all: %v)", state, got.TCP[state], n, got.TCP)
		}
	}
}

func TestNetworkNeedsAtLeastOneTable(t *testing.T) {
	root := t.TempDir()
	if _, err := (&NetworkCollector{ProcDir: root}).Collect(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}

	writeNet(t, root, map[string]string{"tcp": tcpTable}) // IPv6 and UDP switched off
	got, err := (&NetworkCollector{ProcDir: root}).Collect(context.Background())
	if err != nil || len(got.Listeners) != 2 {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestNetworkSharedPortIsListedOnce(t *testing.T) {
	root := t.TempDir()
	table := `  sl  local_address rem_address   st
  0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 111 1 0
  1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 112 1 0
`
	writeNet(t, root, map[string]string{"tcp": table})
	got, err := (&NetworkCollector{ProcDir: root}).Collect(context.Background())
	if err != nil || len(got.Listeners) != 1 {
		t.Fatalf("got %+v, %v", got.Listeners, err)
	}
}

func TestParseHexAddr(t *testing.T) {
	tests := []struct {
		in   string
		ip   string
		port int
	}{
		{"0100007F:0050", "127.0.0.1", 80},
		{"00000000:1F90", "0.0.0.0", 8080},
		{"0F02000A:0050", "10.0.2.15", 80},
		{"00000000000000000000000001000000:0016", "::1", 22},
		{"00000000000000000000000000000000:0000", "::", 0},
		{"0000000000000000FFFF00000100007F:0050", "127.0.0.1", 80}, // IPv4 inside IPv6
	}
	for _, tt := range tests {
		ip, port, err := parseHexAddr(tt.in)
		if err != nil || ip != tt.ip || port != tt.port {
			t.Errorf("parseHexAddr(%q) = %q, %d, %v; want %q, %d", tt.in, ip, port, err, tt.ip, tt.port)
		}
	}
	for _, bad := range []string{"", "0100007F", "0100007F:ZZZZ", "GG00007F:0050", "0100:0050", "0100007F:12345"} {
		if _, _, err := parseHexAddr(bad); err == nil {
			t.Errorf("parseHexAddr(%q) should fail", bad)
		}
	}
}

func TestSocketInode(t *testing.T) {
	if n, ok := socketInode("socket:[12345]"); !ok || n != 12345 {
		t.Errorf("got %d, %v", n, ok)
	}
	for _, bad := range []string{"", "pipe:[1]", "socket:[x]", "socket:[12", "anon_inode:[eventpoll]"} {
		if _, ok := socketInode(bad); ok {
			t.Errorf("%q should not parse", bad)
		}
	}
}

func TestListenerExposed(t *testing.T) {
	for addr, want := range map[string]bool{
		"0.0.0.0": true, "::": true, "10.0.2.15": true, "192.168.1.5": true,
		"127.0.0.1": false, "127.0.1.1": false, "::1": false, "not-an-ip": false,
	} {
		if got := (Listener{Address: addr}).Exposed(); got != want {
			t.Errorf("Exposed(%q) = %v, want %v", addr, got, want)
		}
	}
}
