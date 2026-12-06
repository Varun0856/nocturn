//go:build linux || darwin || freebsd || openbsd || dragonfly

package collector

import (
	"fmt"
	"syscall"
)

// diskUsage returns the size of the filesystem that holds path, and the
// bytes available to normal users.
func diskUsage(path string) (total, free uint64, err error) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(path, &fs); err != nil {
		return 0, 0, fmt.Errorf("disk: statfs %s: %w", path, err)
	}
	// The conversions matter: these field types differ between systems.
	bsize := uint64(fs.Bsize)
	return uint64(fs.Blocks) * bsize, uint64(fs.Bavail) * bsize, nil
}
