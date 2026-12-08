//go:build linux || darwin || freebsd || openbsd || dragonfly

package collector

import (
	"fmt"
	"syscall"
)

// statFilesystem returns the sizes of the filesystem that holds path.
func statFilesystem(path string) (total, free, inodes, inodesFree uint64, err error) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(path, &fs); err != nil {
		return 0, 0, 0, 0, fmt.Errorf("statfs %s: %w", path, err)
	}
	// The conversions matter: these field types differ between systems.
	bsize := uint64(fs.Bsize)
	return uint64(fs.Blocks) * bsize, uint64(fs.Bavail) * bsize, uint64(fs.Files), uint64(fs.Ffree), nil
}
