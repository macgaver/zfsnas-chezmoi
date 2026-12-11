package handlers

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"zfsnas/internal/scheduler"
)

func TestPolicyReplicationBases(t *testing.T) {
	p := &scheduler.Policy{
		LocalReplEnabled: true, LocalReplDataset: "backup/data", LastLocalReplSnap: "auto-1",
		ReplicationEnabled: true, ReplicationHost: "nas.example.com", ReplicationDataset: "tank/data", LastRepSnap: "auto-2",
	}
	if got := policyReplicationBases(p); !reflect.DeepEqual(got, map[string]bool{"auto-1": true, "auto-2": true}) {
		t.Fatalf("bases %v", got)
	}
	p.LocalReplEnabled, p.ReplicationEnabled = false, false
	if got := policyReplicationBases(p); len(got) != 0 {
		t.Fatalf("disabled replications must not pin snapshots: %v", got)
	}
}

// #211: retention must run after the replications, or it can delete the
// base before a failed replication had a chance to catch up.
func TestScheduledRetentionRunsAfterReplication(t *testing.T) {
	b, err := os.ReadFile("schedules.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	fn := src[strings.Index(src, "func execScheduledSnapshot("):]
	fn = fn[:strings.Index(fn, "\nfunc ")]
	prune := strings.Index(fn, "system.PrunePolicySnapshots(")
	local := strings.Index(fn, "system.RunLocalReplication(")
	remote := strings.Index(fn, "system.RunReplication(")
	if prune < 0 || local < 0 || remote < 0 || prune < local || prune < remote {
		t.Fatalf("order: prune@%d local@%d remote@%d", prune, local, remote)
	}
	if !strings.Contains(fn[prune-400:prune+300], "Protect:") {
		t.Fatal("retention must protect the replication bases")
	}
}
