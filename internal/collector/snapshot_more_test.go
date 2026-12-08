package collector

import (
	"context"
	"errors"
	"testing"
)

type stubProcesses struct {
	out []Process
	err error
}

func (s stubProcesses) Collect(context.Context) ([]Process, error) { return s.out, s.err }

type stubNetwork struct {
	out Network
	err error
}

func (s stubNetwork) Collect(context.Context) (Network, error) { return s.out, s.err }

type stubFilesystems struct {
	out []Filesystem
	err error
}

func (s stubFilesystems) Collect(context.Context) ([]Filesystem, error) { return s.out, s.err }

type stubPressure struct {
	out Pressure
	err error
}

func (s stubPressure) Collect(context.Context) (Pressure, error) { return s.out, s.err }

type stubKernel struct {
	out []KernelEvent
	err error
}

func (s stubKernel) Collect(context.Context) ([]KernelEvent, error) { return s.out, s.err }

func TestSnapshotCarriesTheWiderSources(t *testing.T) {
	c := &Collectors{
		Processes:   stubProcesses{out: []Process{{PID: 1, Name: "init"}}},
		Network:     stubNetwork{out: Network{TCP: map[string]int{"LISTEN": 2}}},
		Filesystems: stubFilesystems{out: []Filesystem{{Mount: "/"}}},
		Pressure:    stubPressure{out: Pressure{MemorySome: 12}},
		Kernel:      stubKernel{out: []KernelEvent{{Kind: KernelOOM}}},
	}
	snap := c.Collect(context.Background())

	if len(snap.Errors) != 0 {
		t.Fatalf("errors = %v", snap.Errors)
	}
	if len(snap.Processes) != 1 || snap.Network.TCP["LISTEN"] != 2 || len(snap.Filesystems) != 1 || len(snap.KernelEvents) != 1 {
		t.Errorf("snapshot = %+v", snap)
	}
	if !snap.HavePressure || snap.Pressure.MemorySome != 12 {
		t.Errorf("pressure = %+v, have = %v", snap.Pressure, snap.HavePressure)
	}
}

func TestAFailedSourceLeavesItsFieldEmptyAndIsReported(t *testing.T) {
	boom := errors.New("boom")
	c := &Collectors{
		Processes:   stubProcesses{out: []Process{{PID: 1}}, err: boom},
		Network:     stubNetwork{out: Network{TCP: map[string]int{"LISTEN": 1}}, err: boom},
		Filesystems: stubFilesystems{out: []Filesystem{{Mount: "/"}}, err: boom},
		Pressure:    stubPressure{out: Pressure{MemorySome: 12}, err: boom},
		Kernel:      stubKernel{out: []KernelEvent{{Kind: KernelOOM}}, err: boom},
	}
	snap := c.Collect(context.Background())

	for _, name := range []string{"processes", "network", "filesystems", "pressure", "kernel"} {
		if !errors.Is(snap.Errors[name], boom) {
			t.Errorf("Errors[%q] = %v", name, snap.Errors[name])
		}
	}
	if snap.Processes != nil || snap.Network.TCP != nil || snap.Filesystems != nil || snap.KernelEvents != nil {
		t.Errorf("a failed source must leave its data empty: %+v", snap)
	}
	if snap.HavePressure || snap.Pressure.MemorySome != 0 {
		t.Errorf("failed pressure must not look like a real zero: %+v", snap)
	}
}

func TestMissingSourcesAreSimplySkipped(t *testing.T) {
	snap := (&Collectors{}).Collect(context.Background())
	if len(snap.Errors) != 0 || snap.HavePressure {
		t.Errorf("snapshot = %+v", snap)
	}
}
