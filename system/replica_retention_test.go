package system

import (
	"reflect"
	"strings"
	"testing"
)

func TestReplicaPrunePlan(t *testing.T) {
	snaps := []string{"auto-1", "manual-x", "auto-2", "auto-3", "autumn-1", "auto-4"}
	if got := replicaPrunePlan(snaps, "auto", 2, "auto-4"); !reflect.DeepEqual(got, []string{"auto-1", "auto-2"}) {
		t.Fatalf("got %v (manual and other labels stay)", got)
	}
	// The base of the next incremental survives even when it is old.
	if got := replicaPrunePlan(snaps, "auto", 1, "auto-2"); !reflect.DeepEqual(got, []string{"auto-1", "auto-3"}) {
		t.Fatalf("got %v", got)
	}
	if got := replicaPrunePlan(snaps, "auto", 0, ""); got != nil {
		t.Fatalf("keep 0 = keep everything, got %v", got)
	}
	if got := replicaPrunePlan(snaps, "auto", 9, ""); got != nil {
		t.Fatalf("under the limit, got %v", got)
	}
}

func TestPruneReplicaSnapshots(t *testing.T) {
	f := &fakeZFS{dst: snaps("auto-1:1", "auto-2:2", "auto-3:3"), dstExists: true}
	withFakeZFS(t, f)
	n, errs := PruneReplicaSnapshots("", "back/dst", "auto", 1, true, "auto-3")
	if n != 2 || len(errs) != 0 {
		t.Fatalf("n=%d errs=%v", n, errs)
	}
	if d := strings.Join(f.destroyed(), ","); d != "destroy -r back/dst@auto-1,destroy -r back/dst@auto-2" {
		t.Fatalf("destroyed %s", d)
	}
}

// Remote: the same list and destroys, run over ssh on the target.
func TestPruneReplicaSnapshotsRemote(t *testing.T) {
	f := &fakeZFS{dst: snaps("auto-1:1", "auto-2:2"), dstExists: true}
	withFakeZFS(t, f)
	if n, errs := PruneReplicaSnapshots("backup@nas", "back/dst", "auto", 1, false, "auto-2"); n != 1 || len(errs) != 0 {
		t.Fatalf("n=%d errs=%v", n, errs)
	}
	for _, c := range f.cmds {
		if !strings.HasPrefix(c, "backup@nas|") {
			t.Fatalf("ran locally: %s", c)
		}
	}
	if d := strings.Join(f.destroyed(), ","); d != "destroy back/dst@auto-1" {
		t.Fatalf("destroyed %s", d)
	}
}
