package system

import (
	"errors"
	"strings"
	"testing"
)

func poolDatasetTestEnv(t *testing.T, usable func(string) error) *recorder {
	t.Helper()
	rec := &recorder{out: map[string]string{}}
	oldRun, oldUsable, oldRoot := sdnRun, serviceDirUsable, servicePoolDatasetRoot
	sdnRun, serviceDirUsable, servicePoolDatasetRoot = rec, usable, "/var/lib/test-data"
	t.Cleanup(func() { sdnRun, serviceDirUsable, servicePoolDatasetRoot = oldRun, oldUsable, oldRoot })
	return rec
}

func TestServicePoolDatasetKeepsReachableMountpoint(t *testing.T) {
	rec := poolDatasetTestEnv(t, func(string) error { return nil })
	rec.out["zfs get -H -o value mountpoint tank/znas-netstats"] = "/mnt/tank/znas-netstats\n"
	mp, err := servicePoolDataset("tank", "znas-netstats")
	if err != nil || mp != "/mnt/tank/znas-netstats" {
		t.Fatalf("got %q, %v", mp, err)
	}
	if rec.index("zfs set") >= 0 {
		t.Fatalf("mountpoint must not change when reachable: %v", rec.cmds)
	}
}

// A pool folder closed to the portal user (0770 root:group): the dataset is
// mounted under the portal's own folder instead of failing.
func TestServicePoolDatasetRemountsWhenPoolFolderIsClosed(t *testing.T) {
	alt := "/var/lib/test-data/tank/znas-netstats"
	mounted := "/mnt/tank/znas-netstats"
	rec := poolDatasetTestEnv(t, nil)
	serviceDirUsable = func(dir string) error {
		if dir == alt {
			return nil
		}
		return errors.New("permission denied")
	}
	rec.fail = func(cmd string) error {
		if cmd == "zfs set mountpoint="+alt+" tank/znas-netstats" {
			mounted = alt
		}
		rec.out["zfs get -H -o value mountpoint tank/znas-netstats"] = mounted + "\n"
		return nil
	}
	mp, err := servicePoolDataset("tank", "znas-netstats")
	if err != nil || mp != alt {
		t.Fatalf("got %q, %v (cmds %v)", mp, err, rec.cmds)
	}
	if rec.index("zfs set mountpoint="+alt) < 0 {
		t.Fatalf("expected a remount: %v", rec.cmds)
	}
}

func TestServicePoolDatasetReportsUnwritableMountpoint(t *testing.T) {
	rec := poolDatasetTestEnv(t, func(string) error { return errors.New("permission denied") })
	rec.out["zfs get -H -o value mountpoint tank/znas-webproxy"] = "/var/lib/test-data/tank/znas-webproxy\n"
	_, err := servicePoolDataset("tank", "znas-webproxy")
	if err == nil || !strings.Contains(err.Error(), "cannot write") {
		t.Fatalf("want a clear error, got %v", err)
	}
}

func TestServicePoolDatasetRejectsBadPoolName(t *testing.T) {
	poolDatasetTestEnv(t, func(string) error { return nil })
	if _, err := servicePoolDataset("../etc", "znas-netstats"); err == nil {
		t.Fatal("expected an invalid pool name error")
	}
}
