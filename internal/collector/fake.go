package collector

import (
	"context"
	"fmt"
)

// FakeRunner is a Runner for tests. It returns canned output and never
// starts a process, so tests are fast, deterministic and cannot hurt anything.
// It is not safe for concurrent use.
type FakeRunner struct {
	Outputs map[string]string // command -> stdout
	Errors  map[string]error  // command -> error (checked first)
	Calls   []string          // every command received, in order
}

// Run implements Runner.
func (f *FakeRunner) Run(_ context.Context, command string) (string, error) {
	f.Calls = append(f.Calls, command)
	if err, ok := f.Errors[command]; ok {
		return "", err
	}
	out, ok := f.Outputs[command]
	if !ok {
		return "", fmt.Errorf("fake runner: unexpected command %q", command)
	}
	return out, nil
}
