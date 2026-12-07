//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package collector

import "os/exec"

// ownProcessGroup does nothing on platforms where we have not implemented
// process groups. nocturn targets Linux; this keeps other platforms building.
func ownProcessGroup(*exec.Cmd) {}
