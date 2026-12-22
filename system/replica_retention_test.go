package system

import (
	"reflect"
	"strings"
	"testing"
)

func TestReplicaPrunePlan(t *testing.T) {
	snaps := []string{"auto-20261201-000000", "manual-x", "auto-weekly-20261201-000000", "auto-20261202-000000", "auto-20261203-000000", "autumn-20261201-000000", "auto-20261204-000000"}
	if got := replicaPrunePlan(snaps, "auto", 2, "auto-20261204-000000"); !reflect.DeepEqual(got, []string{"auto-20261201-000000", "auto-20261202-000000"}) {
		t.Fatalf("got %v (manual and other labels stay)", got)
	}
	// The base of the next incremental survives even when it is old.
	if got := replicaPrunePlan(snaps, "auto", 1, "auto-20261202-000000"); !reflect.DeepEqual(got, []string{"auto-20261201-000000", "auto-20261203-000000"}) {
		t.Fatalf("got %v", got)
	}
	if got := replicaPrunePlan(snaps, "auto", 0, ""); got != nil {
		t.Fatalf("keep 0 = keep everything, got %v", got)
	}
	if got := replicaPrunePlan(snaps, "auto", 9, ""); got != nil {
		t.Fatalf("under the limit, got %v", got)
	}
}

// Label "auto" must not count or delete the snapshots of label "auto-weekly".
func TestReplicaPrunePlan_LabelPrefixOfAnother(t *testing.T) {
	snaps := []string{"auto-weekly-20261201-000000", "auto-weekly-20261208-000000", "auto-20261220-000000", "auto-20261221-000000"}
	if got := replicaPrunePlan(snaps, "auto", 1, ""); !reflect.DeepEqual(got, []string{"auto-20261220-000000"}) {
		t.Fatalf("got %v", got)
	}
	if got := replicaPrunePlan(snaps, "auto-weekly", 1, ""); !reflect.DeepEqual(got, []string{"auto-weekly-20261201-000000"}) {
		t.Fatalf("got %v", got)
	}
}

func TestPruneReplicaSnapshots(t *testing.T) {
	f := &fakeZFS{dst: snaps("auto-20261201-000000:1", "auto-20261202-000000:2", "auto-20261203-000000:3"), dstExists: true}
	withFakeZFS(t, f)
	n, errs := PruneReplicaSnapshots("", "back/dst", "auto", 1, true, "auto-20261203-000000")
	if n != 2 || len(errs) != 0 {
		t.Fatalf("n=%d errs=%v", n, errs)
	}
	if d := strings.Join(f.destroyed(), ","); d != "destroy -r back/dst@auto-20261201-000000,destroy -r back/dst@auto-20261202-000000" {
		t.Fatalf("destroyed %s", d)
	}
}

// Remote: the same list and destroys, run over ssh on the target.
func TestPruneReplicaSnapshotsRemote(t *testing.T) {
	f := &fakeZFS{dst: snaps("auto-20261201-000000:1", "auto-20261202-000000:2"), dstExists: true}
	withFakeZFS(t, f)
	if n, errs := PruneReplicaSnapshots("backup@nas", "back/dst", "auto", 1, false, "auto-20261202-000000"); n != 1 || len(errs) != 0 {
		t.Fatalf("n=%d errs=%v", n, errs)
	}
	for _, c := range f.cmds {
		if !strings.HasPrefix(c, "backup@nas|") {
			t.Fatalf("ran locally: %s", c)
		}
	}
	if d := strings.Join(f.destroyed(), ","); d != "destroy back/dst@auto-20261201-000000" {
		t.Fatalf("destroyed %s", d)
	}
}
