//go:build !(linux || darwin || freebsd || openbsd || dragonfly)

package collector

import "fmt"

// diskUsage is not implemented here. Reporting the source as unavailable
// lets the rest of nocturn carry on instead of failing to build.
func diskUsage(path string) (total, free uint64, err error) {
	return 0, 0, fmt.Errorf("disk usage on this platform: %w", ErrUnavailable)
}
