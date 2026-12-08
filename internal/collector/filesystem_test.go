package collector

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const mountsFile = `sysfs /sys sysfs rw,nosuid 0 0
proc /proc proc rw 0 0
/dev/nvme0n1p2 / ext4 rw,relatime 0 0
/dev/nvme0n1p2 /bind ext4 rw 0 0
tmpfs /run tmpfs rw 0 0
tmpfs /tmp tmpfs rw 0 0
/dev/nvme0n1p1 /boot/efi vfat rw 0 0
/dev/sdb1 /mnt/my\040disk xfs rw 0 0
overlay /var/lib/docker/overlay2/abc/merged overlay rw 0 0
nas:/export /srv/nas nfs4 rw 0 0
/dev/sdc1 /mnt/dead ext4 rw 0 0
`

func writeMounts(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mounts")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func fakeStat(path string) (total, free, inodes, inodesFree uint64, err error) {
	switch path {
	case "/mnt/dead":
		return 0, 0, 0, 0, errors.New("stale file handle")
	case "/":
		return 100 << 30, 40 << 30, 6_000_000, 1_000_000, nil
	default:
		return 10 << 30, 5 << 30, 0, 0, nil
	}
}

func TestFilesystemsListsOnlyRealOnes(t *testing.T) {
	c := &FilesystemCollector{MountsFile: writeMounts(t, mountsFile), Stat: fakeStat, Timeout: time.Second}
	got, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	var mounts []string
	for _, f := range got {
		mounts = append(mounts, f.Mount)
	}
	want := []string{"/", "/boot/efi", "/mnt/my disk", "/srv/nas", "/tmp"}
	if len(mounts) != len(want) {
		t.Fatalf("mounts = %q, want %q", mounts, want)
	}
	for i := range want {
		if mounts[i] != want[i] {
			t.Errorf("mount %d = %q, want %q", i, mounts[i], want[i])
		}
	}

	root := got[0]
	if root.Device != "/dev/nvme0n1p2" || root.Type != "ext4" {
		t.Errorf("root = %+v", root)
	}
	if p := root.UsedPercent(); p < 59.9 || p > 60.1 {
		t.Errorf("UsedPercent = %v", p)
	}
	if p := root.InodesUsedPercent(); p < 83.3 || p > 83.4 {
		t.Errorf("InodesUsedPercent = %v", p)
	}
	if got[1].InodesUsedPercent() != 0 {
		t.Error("a filesystem with no inode limit has no inode usage")
	}
}

func TestFilesystemThatDoesNotAnswerIsSkipped(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	stat := func(path string) (uint64, uint64, uint64, uint64, error) {
		if path == "/srv/nas" {
			<-release // a dead network share
		}
		return fakeStat(path)
	}
	c := &FilesystemCollector{MountsFile: writeMounts(t, mountsFile), Stat: stat, Timeout: 100 * time.Millisecond}

	start := time.Now()
	got, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("collection took %v; one dead share must not hold it up", took)
	}
	for _, f := range got {
		if f.Mount == "/srv/nas" {
			t.Error("the hung share should have been skipped")
		}
	}
	if len(got) != 4 {
		t.Errorf("got %d filesystems, want the 4 that answered", len(got))
	}
}

func TestFilesystemsWithoutAMountsFile(t *testing.T) {
	c := &FilesystemCollector{MountsFile: filepath.Join(t.TempDir(), "none")}
	if _, err := c.Collect(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
}

func TestPercentsOfEmptyFilesystems(t *testing.T) {
	if (Filesystem{}).UsedPercent() != 0 || (Filesystem{}).InodesUsedPercent() != 0 {
		t.Error("an empty filesystem should report 0, not NaN")
	}
	if (Filesystem{TotalBytes: 10, FreeBytes: 99}).UsedPercent() != 0 {
		t.Error("more free than total should not go negative")
	}
}

func TestParseMountsUnescapes(t *testing.T) {
	got := parseMounts("/dev/sdb1 /mnt/a\\040b\\011c xfs rw 0 0\nshort line\n")
	if len(got) != 1 || got[0].mount != "/mnt/a bc" {
		t.Errorf("got %+v", got)
	}
}
