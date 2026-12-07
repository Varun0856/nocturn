//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package audit

import (
	"errors"
	"os"
)

var errNoLocking = errors.New("file locking is not supported on this platform")

// Without a lock, two processes could corrupt the chain, so on platforms
// where we have not implemented locking the log refuses to write. nocturn
// targets Linux; this keeps other platforms compiling.
func lockFile(*os.File) error { return errNoLocking }

func lockShared(*os.File) error { return errNoLocking }

func unlockFile(*os.File) error { return nil }
