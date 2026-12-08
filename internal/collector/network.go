package collector

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Listener is a socket waiting for connections or datagrams.
type Listener struct {
	Proto   string // "tcp" or "udp"
	Address string // the IP address it is bound to
	Port    int
	PID     int    // 0 when the owner could not be found
	Process string // empty when the owner could not be found
}

// Exposed reports whether the socket can be reached from other machines: it
// is bound to a real address or to every address, not only to loopback.
func (l Listener) Exposed() bool {
	ip := net.ParseIP(l.Address)
	return ip != nil && !ip.IsLoopback()
}

// Network is what the machine is doing on the network.
type Network struct {
	Listeners []Listener
	TCP       map[string]int // TCP connections by state, e.g. "ESTABLISHED"; nil if never collected
}

// NetworkCollector reads the kernel's socket tables from /proc/net.
type NetworkCollector struct {
	ProcDir string // usually /proc
}

// NewNetworkCollector returns a NetworkCollector that reads the real /proc.
func NewNetworkCollector() *NetworkCollector { return &NetworkCollector{ProcDir: "/proc"} }

var tcpStates = map[string]string{
	"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
	"05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
	"09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING", "0C": "NEW_SYN_RECV",
}

type socket struct {
	proto, addr string
	port        int
	state       string
	inode       uint64
}

// Collect lists listeners and counts TCP connections. Finding which process
// owns a socket needs permission to look at that process, so owners of other
// users' sockets are only known when running as root.
func (c *NetworkCollector) Collect(ctx context.Context) (Network, error) {
	files := []struct{ name, proto string }{
		{"net/tcp", "tcp"}, {"net/tcp6", "tcp"}, {"net/udp", "udp"}, {"net/udp6", "udp"},
	}
	var socks []socket
	read := false
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(c.ProcDir, f.name))
		if errors.Is(err, os.ErrNotExist) {
			continue // for example, IPv6 switched off
		}
		if err != nil {
			return Network{}, fmt.Errorf("network: %w", err)
		}
		read = true
		socks = append(socks, parseSockets(f.proto, string(data))...)
	}
	if !read {
		return Network{}, fmt.Errorf("network: %w (needs Linux)", ErrUnavailable)
	}

	result := Network{TCP: map[string]int{}}
	var listeners []Listener
	var inodes []uint64 // the inode of each listener, in the same order
	want := map[uint64]bool{}
	seen := map[string]bool{}
	for _, s := range socks {
		if s.proto == "tcp" {
			result.TCP[s.state]++
		}
		// A UDP socket that is bound but not connected is "closed" to the kernel.
		listening := (s.proto == "tcp" && s.state == "LISTEN") || (s.proto == "udp" && s.state == "CLOSE")
		if !listening {
			continue
		}
		key := fmt.Sprintf("%s|%s|%d", s.proto, s.addr, s.port)
		if seen[key] { // several sockets can share a port (SO_REUSEPORT)
			continue
		}
		seen[key] = true
		listeners = append(listeners, Listener{Proto: s.proto, Address: s.addr, Port: s.port})
		inodes = append(inodes, s.inode)
		if s.inode != 0 {
			want[s.inode] = true
		}
	}

	owners := c.owners(ctx, want)
	for i := range listeners {
		if o, ok := owners[inodes[i]]; ok {
			listeners[i].PID, listeners[i].Process = o.pid, o.name
		}
	}
	slices.SortFunc(listeners, func(a, b Listener) int {
		if c := cmp.Compare(a.Port, b.Port); c != 0 {
			return c
		}
		if c := strings.Compare(a.Proto, b.Proto); c != 0 {
			return c
		}
		return strings.Compare(a.Address, b.Address)
	})
	result.Listeners = listeners
	return result, nil
}

type owner struct {
	pid  int
	name string
}

// owners finds which process holds each wanted socket by looking for
// "socket:[inode]" among every readable process's open files.
func (c *NetworkCollector) owners(ctx context.Context, want map[uint64]bool) map[uint64]owner {
	found := map[uint64]owner{}
	if len(want) == 0 {
		return found
	}
	entries, err := os.ReadDir(c.ProcDir)
	if err != nil {
		return found
	}
	for _, e := range entries {
		if ctx.Err() != nil || len(found) == len(want) {
			break
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		procDir := filepath.Join(c.ProcDir, e.Name())
		fds, err := os.ReadDir(filepath.Join(procDir, "fd"))
		if err != nil {
			continue // not ours to look at, or it just exited
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(procDir, "fd", fd.Name()))
			if err != nil {
				continue
			}
			inode, ok := socketInode(target)
			if !ok || !want[inode] {
				continue
			}
			if _, dup := found[inode]; !dup {
				found[inode] = owner{pid: pid, name: procName(procDir)}
			}
		}
	}
	return found
}

func socketInode(target string) (uint64, bool) {
	rest, ok := strings.CutPrefix(target, "socket:[")
	if !ok {
		return 0, false
	}
	num, ok := strings.CutSuffix(rest, "]")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseUint(num, 10, 64)
	return n, err == nil
}

func procName(procDir string) string {
	b, err := os.ReadFile(filepath.Join(procDir, "comm"))
	if err != nil {
		return ""
	}
	return dropControls(strings.TrimSpace(string(b)))
}

// parseSockets reads one of the /proc/net tables. Lines that do not look right
// are skipped rather than failing the whole table.
func parseSockets(proto, data string) []socket {
	var out []socket
	for i, line := range strings.Split(data, "\n") {
		if i == 0 {
			continue // the header
		}
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		addr, port, err := parseHexAddr(f[1])
		if err != nil {
			continue
		}
		state, ok := tcpStates[strings.ToUpper(f[3])]
		if !ok {
			state = "UNKNOWN"
		}
		inode, _ := strconv.ParseUint(f[9], 10, 64)
		out = append(out, socket{proto: proto, addr: addr, port: port, state: state, inode: inode})
	}
	return out
}

// parseHexAddr reads "0100007F:0050" (127.0.0.1 port 80). The kernel prints
// each 32-bit word of an address in the machine's byte order, which is
// little-endian on x86 and ARM, so every word is reversed.
func parseHexAddr(s string) (ip string, port int, err error) {
	host, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0, errors.New("address has no port")
	}
	p, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return "", 0, fmt.Errorf("bad port %q: %w", portHex, err)
	}
	raw, err := hex.DecodeString(host)
	if err != nil {
		return "", 0, fmt.Errorf("bad address %q: %w", host, err)
	}
	switch len(raw) {
	case 4:
		return net.IPv4(raw[3], raw[2], raw[1], raw[0]).String(), int(p), nil
	case 16:
		var b [16]byte
		for w := 0; w < 4; w++ {
			b[w*4], b[w*4+1], b[w*4+2], b[w*4+3] = raw[w*4+3], raw[w*4+2], raw[w*4+1], raw[w*4]
		}
		return net.IP(b[:]).String(), int(p), nil
	}
	return "", 0, fmt.Errorf("address %q has %d bytes", host, len(raw))
}
