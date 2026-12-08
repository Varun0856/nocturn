//go:build !(linux || darwin || freebsd || openbsd || dragonfly)

package collector

import "fmt"

func statFilesystem(path string) (total, free, inodes, inodesFree uint64, err error) {
	return 0, 0, 0, 0, fmt.Errorf("filesystem sizes on this platform: %w", ErrUnavailable)
}
