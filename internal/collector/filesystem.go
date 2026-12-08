package collector

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
)

// Filesystem is one mounted disk or network share.
type Filesystem struct {
	Mount, Device, Type     string
	TotalBytes, FreeBytes   uint64 // free means available to normal users
	InodesTotal, InodesFree uint64 // 0 when the filesystem has no fixed inode count
}

// UsedPercent is how full the filesystem is, 0-100.
func (f Filesystem) UsedPercent() float64 {
	if f.TotalBytes == 0 {
		return 0
	}
	return 100 * float64(f.TotalBytes-min(f.FreeBytes, f.TotalBytes)) / float64(f.TotalBytes)
}

// InodesUsedPercent is how many of the filesystem's inodes are taken, 0-100.
// A filesystem that runs out of inodes cannot create files even with free space.
func (f Filesystem) InodesUsedPercent() float64 {
	if f.InodesTotal == 0 {
		return 0
	}
	return 100 * float64(f.InodesTotal-min(f.InodesFree, f.InodesTotal)) / float64(f.InodesTotal)
}

// FilesystemCollector lists the real filesystems.
type FilesystemCollector struct {
	MountsFile string        // usually /proc/mounts
	Timeout    time.Duration // for one filesystem to answer; a dead network share can hang
	// Stat reads sizes for a mount point. Tests replace it.
	Stat func(path string) (total, free, inodes, inodesFree uint64, err error)
}

// NewFilesystemCollector returns a collector for this machine.
func NewFilesystemCollector() *FilesystemCollector {
	return &FilesystemCollector{MountsFile: "/proc/mounts", Timeout: 3 * time.Second, Stat: statFilesystem}
}

type mountEntry struct{ device, mount, fstype string }

// Disks that hold data. Pseudo filesystems (proc, sysfs, cgroups), container
// layers (overlay) and package images (squashfs) are left out on purpose.
var realFilesystems = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true,
	"f2fs": true, "jfs": true, "reiserfs": true, "vfat": true, "exfat": true,
	"ntfs": true, "ntfs3": true, "fuseblk": true, "nfs": true, "nfs4": true, "cifs": true,
}

var mountUnescaper = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

func parseMounts(data string) []mountEntry {
	var out []mountEntry
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		out = append(out, mountEntry{
			device: dropControls(mountUnescaper.Replace(f[0])),
			mount:  dropControls(mountUnescaper.Replace(f[1])),
			fstype: f[2],
		})
	}
	return out
}

func wantMount(m mountEntry) bool {
	if m.fstype == "tmpfs" {
		return m.mount == "/tmp" // a full /tmp breaks things; other tmpfs mounts are noise
	}
	if !realFilesystems[m.fstype] {
		return false
	}
	for _, prefix := range []string{"/var/lib/docker/", "/var/lib/containers/", "/var/snap/", "/snap/", "/run/"} {
		if strings.HasPrefix(m.mount, prefix) {
			return false
		}
	}
	return true
}

// Collect reads sizes for every real filesystem. One that cannot be read, or
// does not answer in time, is skipped so it cannot hold up the others.
func (c *FilesystemCollector) Collect(ctx context.Context) ([]Filesystem, error) {
	data, err := os.ReadFile(c.MountsFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("filesystems: %w (needs Linux)", ErrUnavailable)
	}
	if err != nil {
		return nil, fmt.Errorf("filesystems: %w", err)
	}

	var out []Filesystem
	seen := map[string]bool{} // by device: bind mounts and subvolumes repeat the same numbers
	for _, m := range parseMounts(string(data)) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !wantMount(m) || seen[m.device] {
			continue
		}
		total, free, inodes, inodesFree, err := c.stat(m.mount)
		if err != nil || total == 0 {
			continue
		}
		seen[m.device] = true
		out = append(out, Filesystem{
			Mount: m.mount, Device: m.device, Type: m.fstype,
			TotalBytes: total, FreeBytes: free, InodesTotal: inodes, InodesFree: inodesFree,
		})
	}
	slices.SortFunc(out, func(a, b Filesystem) int { return strings.Compare(a.Mount, b.Mount) })
	return out, nil
}

func (c *FilesystemCollector) stat(mount string) (total, free, inodes, inodesFree uint64, err error) {
	stat := c.Stat
	if stat == nil {
		stat = statFilesystem
	}
	type result struct {
		total, free, inodes, inodesFree uint64
		err                             error
	}
	ch := make(chan result, 1) // buffered so a late answer does not leak the goroutine
	go func() {
		var r result
		r.total, r.free, r.inodes, r.inodesFree, r.err = stat(mount)
		ch <- r
	}()

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	select {
	case r := <-ch:
		return r.total, r.free, r.inodes, r.inodesFree, r.err
	case <-time.After(timeout):
		return 0, 0, 0, 0, fmt.Errorf("filesystems: %s did not answer within %v", mount, timeout)
	}
}
