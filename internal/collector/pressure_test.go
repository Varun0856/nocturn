package collector

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func writePressure(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "pressure"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(root, "pressure", name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestPressureCollect(t *testing.T) {
	root := writePressure(t, map[string]string{
		"cpu":    "some avg10=12.50 avg60=8.00 avg300=3.00 total=123456\n",
		"memory": "some avg10=31.00 avg60=20.00 avg300=9.00 total=99\nfull avg10=7.25 avg60=4.00 avg300=1.00 total=44\n",
		"io":     "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
	})
	got, err := (&PressureCollector{ProcDir: root}).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := Pressure{CPUSome: 12.5, MemorySome: 31, MemoryFull: 7.25}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestPressureAcceptsACPUFullLine(t *testing.T) {
	root := writePressure(t, map[string]string{
		"cpu":    "some avg10=1.00 avg60=0 avg300=0 total=1\nfull avg10=0.00 avg60=0 avg300=0 total=0\n",
		"memory": "some avg10=0.00 avg60=0 avg300=0 total=0\nfull avg10=0.00 avg60=0 avg300=0 total=0\n",
		"io":     "some avg10=0.00 avg60=0 avg300=0 total=0\nfull avg10=0.00 avg60=0 avg300=0 total=0\n",
	})
	if _, err := (&PressureCollector{ProcDir: root}).Collect(context.Background()); err != nil {
		t.Fatalf("newer kernels add a full line for cpu: %v", err)
	}
}

func TestPressureUnavailable(t *testing.T) {
	if _, err := (&PressureCollector{ProcDir: t.TempDir()}).Collect(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
}

func TestPressureGarbage(t *testing.T) {
	root := writePressure(t, map[string]string{"cpu": "nonsense\n", "memory": "", "io": ""})
	if _, err := (&PressureCollector{ProcDir: root}).Collect(context.Background()); err == nil || errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want a parse error that is not 'unavailable'", err)
	}
}
