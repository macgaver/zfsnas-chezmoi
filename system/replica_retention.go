package system

import (
	"fmt"
	"regexp"
	"strings"
)

// Retention on a replication destination, local or remote (#211). The policy's Keep
// applies to the source; a destination otherwise keeps every snapshot it
// ever received, because each incremental (-I) brings the intermediate
// snapshots along and nothing prunes the far side.

var policySnapTimeRe = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}$`)

// isPolicySnapName: snap is exactly "<label>-<YYYYMMDD-HHMMSS>", the name
// CreatePolicySnapshot gives. Label "auto" does not own "auto-weekly-…".
func isPolicySnapName(snap, label string) bool {
	rest, ok := strings.CutPrefix(snap, label+"-")
	return ok && policySnapTimeRe.MatchString(rest)
}

// replicaPrunePlan picks the destination snapshots to delete: of those named
// like the policy's own ("<label>-<time>", oldest first as listed), all but the
// newest keep. protect (the snapshot the next incremental starts from) is
// never deleted. Snapshots with other names (manual, another policy's) are
// not the policy's to prune. (A label shared by two policies cannot be told
// apart here: the caller does not prune then.)
func replicaPrunePlan(snaps []string, label string, keep int, protect string) []string {
	if keep < 1 {
		return nil
	}
	var own []string
	for _, s := range snaps {
		if isPolicySnapName(s, label) {
			own = append(own, s)
		}
	}
	if len(own) <= keep {
		return nil
	}
	var drop []string
	for _, s := range own[:len(own)-keep] {
		if s != protect {
			drop = append(drop, s)
		}
	}
	return drop
}

// PruneReplicaSnapshots applies keep to the destination dataset dst, on
// this host (target "") or over ssh (target "user@host", see
// ReplicationSSHTarget). With recursive (a -R replication) each name is
// destroyed in the children too, where the stream put the same snapshots.
// Returns how many were deleted.
func PruneReplicaSnapshots(target, dst, label string, keep int, recursive bool, protect string) (int, []error) {
	if keep < 1 {
		return 0, nil
	}
	list, err := replListSnaps(target, dst)
	if err != nil {
		return 0, []error{err}
	}
	names := make([]string, len(list))
	for i, s := range list {
		names[i] = s.Name
	}
	var errs []error
	n := 0
	for _, name := range replicaPrunePlan(names, label, keep, protect) {
		args := []string{"destroy"}
		if recursive {
			args = append(args, "-r")
		}
		if out, err := replRunner(target, append(args, dst+"@"+name)...); err != nil {
			errs = append(errs, fmt.Errorf("%s@%s: %s", dst, name, firstLine(out, err)))
			continue
		}
		n++
	}
	return n, errs
}
