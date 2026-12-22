package system

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// Replication base selection (#195).
//
// The incremental base of a replication is never taken on trust from the
// remembered "last sent" snapshot: both sides are asked what they hold and
// the newest snapshot they share (same ZFS GUID, so a rename or a reinstall
// does not matter) is used. Nothing is ever deleted on the destination
// without the user's confirmation; when the destination holds snapshots or
// data that would be lost, the run stops with a ReplicationConfirmError.

// replSnap is one snapshot: Name is the part after "@".
type replSnap struct {
	Name string
	GUID string
}

// replDest is what the destination holds.
type replDest struct {
	Exists bool
	Used   int64
	Snaps  []replSnap // oldest first
}

// replEmptyBytes: a destination without snapshots that uses less than this
// is a freshly created, empty dataset — it may be overwritten.
const replEmptyBytes = 1 << 20

// Plan modes.
const (
	replFull        = "full"
	replIncremental = "incremental"
	replUpToDate    = "uptodate"
	replBlocked     = "blocked"
)

// Kinds of confirmation a blocked plan needs.
const (
	ReplConfirmNoCommon = "no-common" // destination snapshots, none shared: delete them all, send everything
	ReplConfirmDiverged = "diverged"  // destination snapshots newer than the shared one: delete them
	ReplConfirmNotEmpty = "not-empty" // destination data without snapshots: overwrite it
)

type replPlan struct {
	Mode    string
	Base    string   // incremental base (Mode incremental) or the snapshot already there (uptodate)
	Kind    string   // Mode blocked: one of ReplConfirm*
	Destroy []string // destination snapshots that would be deleted
	Used    int64    // destination data size (Kind not-empty)
	// Restore: properties set by hand on a destination that had to be
	// removed before a full send (see replClearDestination); put back on
	// the received copy by replRestoreProps.
	Restore [][2]string
	// Cleared: the destination was removed for this full send.
	Cleared bool
}

// planReplication picks how to send sendSnap ("" = a snapshot not created
// yet, so it cannot already be on the destination).
func planReplication(src []replSnap, dst replDest, sendSnap string) replPlan {
	if !dst.Exists {
		return replPlan{Mode: replFull}
	}
	where := map[string]int{}
	for i, s := range dst.Snaps {
		if s.GUID != "" {
			where[s.GUID] = i
		}
	}
	// Newest source snapshot that the destination also holds.
	for i := len(src) - 1; i >= 0; i-- {
		j, ok := where[src[i].GUID]
		if !ok || src[i].GUID == "" {
			continue
		}
		if sendSnap != "" && src[i].Name == sendSnap {
			return replPlan{Mode: replUpToDate, Base: sendSnap}
		}
		if newer := dst.Snaps[j+1:]; len(newer) > 0 {
			return replPlan{Mode: replBlocked, Kind: ReplConfirmDiverged, Base: src[i].Name, Destroy: snapNames(newer)}
		}
		return replPlan{Mode: replIncremental, Base: src[i].Name}
	}
	if len(dst.Snaps) > 0 {
		return replPlan{Mode: replBlocked, Kind: ReplConfirmNoCommon, Destroy: snapNames(dst.Snaps)}
	}
	if dst.Used > replEmptyBytes {
		return replPlan{Mode: replBlocked, Kind: ReplConfirmNotEmpty, Used: dst.Used}
	}
	return replPlan{Mode: replFull}
}

func snapNames(s []replSnap) []string {
	out := make([]string, len(s))
	for i, x := range s {
		out[i] = x.Name
	}
	return out
}

// ReplicationConfirmError: the run stopped before deleting anything on the
// destination. Running again with the destroy allowed goes ahead.
type ReplicationConfirmError struct {
	Kind    string   `json:"kind"`
	Dest    string   `json:"dest"`
	Base    string   `json:"base,omitempty"`
	Destroy []string `json:"destroy,omitempty"`
	Used    int64    `json:"used,omitempty"`
	// Children: datasets under the destination that go too (a recursive
	// replication, all of them also on the source).
	Children []string `json:"children,omitempty"`
}

func (e *ReplicationConfirmError) Error() string {
	switch e.Kind {
	case ReplConfirmDiverged:
		return fmt.Sprintf("%s has %d snapshot%s newer than the last one in common (@%s): %s. Nothing was deleted; confirm to delete %s and continue.",
			e.Dest, len(e.Destroy), replPlural(len(e.Destroy)), e.Base, listSome(e.Destroy), itThem(len(e.Destroy)))
	case ReplConfirmNotEmpty:
		if n := len(e.Children); n > 0 {
			return fmt.Sprintf("%s already holds %s of data in itself and %d dataset%s below it (%s), and no snapshot in common. Nothing was overwritten; confirm to delete and replace all of it.",
				e.Dest, replHumanBytes(e.Used), n, replPlural(n), strings.Join(firstN(e.Children, 5), ", "))
		}
		return fmt.Sprintf("%s already holds %s of data and no snapshot in common. Nothing was overwritten; confirm to replace its contents.",
			e.Dest, replHumanBytes(e.Used))
	default:
		return fmt.Sprintf("%s has %d snapshot%s but none in common with the source (%s). Nothing was deleted; confirm to delete %s and send everything again.",
			e.Dest, len(e.Destroy), replPlural(len(e.Destroy)), listSome(e.Destroy), itThem(len(e.Destroy)))
	}
}

func firstN(l []string, n int) []string {
	if len(l) <= n {
		return l
	}
	return append(append([]string{}, l[:n]...), fmt.Sprintf("and %d more", len(l)-n))
}

func itThem(n int) string {
	if n == 1 {
		return "it"
	}
	return "them"
}

func replPlural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func listSome(names []string) string {
	const max = 5
	var b []string
	for i, n := range names {
		if i == max {
			b = append(b, fmt.Sprintf("and %d more", len(names)-max))
			break
		}
		b = append(b, "@"+n)
	}
	return strings.Join(b, ", ")
}

// replHumanBytes: 1.5 GiB style.
func replHumanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// remoteZFSCmd is how zfs is called on a replication target: directly when
// the remote user is root (a target without sudo, such as a stock Proxmox VE
// host, would otherwise fail), through passwordless sudo for anyone else.
func remoteZFSCmd(target string) string {
	if strings.HasPrefix(target, "root@") {
		return "zfs"
	}
	return "sudo zfs"
}

// replRunner runs a zfs command locally (target == "") or over ssh.
var replRunner = func(target string, args ...string) (string, error) {
	var cmd *exec.Cmd
	if target == "" {
		cmd = exec.Command("sudo", append([]string{"zfs"}, args...)...)
	} else {
		q := make([]string, len(args))
		for i, a := range args {
			q[i] = shellQuote(a)
		}
		cmd = exec.Command("ssh", append(replicationSSHOpts(), target, remoteZFSCmd(target)+" "+strings.Join(q, " "))...)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// replListSnaps: the dataset's own snapshots, oldest first.
func replListSnaps(target, ds string) ([]replSnap, error) {
	out, err := replRunner(target, "list", "-H", "-p", "-o", "name,guid", "-t", "snapshot", "-d", "1", "-s", "createtxg", ds)
	if err != nil {
		return nil, fmt.Errorf("list snapshots of %s: %s", ds, firstLine(out, err))
	}
	var s []replSnap
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimSpace(l), "\t")
		if len(f) < 2 || !strings.HasPrefix(f[0], ds+"@") {
			continue
		}
		s = append(s, replSnap{Name: f[0][len(ds)+1:], GUID: f[1]})
	}
	return s, nil
}

// replInspectDest: whether the destination exists, its size and snapshots.
func replInspectDest(target, ds string) (replDest, error) {
	out, err := replRunner(target, "list", "-H", "-p", "-o", "name,used", ds)
	if err != nil {
		if strings.Contains(out, "does not exist") {
			return replDest{}, nil
		}
		return replDest{}, fmt.Errorf("check the destination %s: %s", ds, firstLine(out, err))
	}
	d := replDest{Exists: true}
	if f := strings.Split(strings.TrimSpace(out), "\t"); len(f) >= 2 {
		d.Used, _ = strconv.ParseInt(f[1], 10, 64)
	}
	if d.Snaps, err = replListSnaps(target, ds); err != nil {
		return replDest{}, err
	}
	return d, nil
}

// replPrepare decides how to send and, when allowed, deletes what has to
// go on the destination. sendSnap is the snapshot suffix ("" = not created
// yet). It returns the plan to follow (never blocked).
func replPrepare(target, src, dst, sendSnap, lastSnap string, recursive, allowDestroy bool, send func(string)) (replPlan, error) {
	srcSnaps, err := replListSnaps("", src)
	if err != nil {
		return replPlan{}, err
	}
	dest, err := replInspectDest(target, dst)
	if err != nil {
		return replPlan{}, err
	}
	p := planReplication(srcSnaps, dest, sendSnap)
	// A full send over an existing destination removes it first: make sure
	// nothing but a copy of the source can go with it, before any deletion.
	var children []string
	if dest.Exists && (p.Mode == replFull || (p.Mode == replBlocked && p.Kind != ReplConfirmDiverged)) {
		if children, err = replCheckReplaceable(target, src, dst, recursive); err != nil {
			return replPlan{}, err
		}
		if p.Mode == replFull && len(children) > 0 {
			p = replPlan{Mode: replBlocked, Kind: ReplConfirmNotEmpty, Used: dest.Used}
		}
	}
	switch p.Mode {
	case replFull:
		if !dest.Exists {
			send(fmt.Sprintf("Destination %s does not exist yet: full send.", dst))
			return p, nil
		}
		send(fmt.Sprintf("Destination %s is empty: full send.", dst))
		restore, err := replClearDestination(target, src, dst, false, send)
		if err != nil {
			return replPlan{}, err
		}
		p.Restore, p.Cleared = restore, true
		return p, nil
	case replUpToDate:
		send(fmt.Sprintf("@%s is already on the destination: nothing to send.", sendSnap))
		return p, nil
	case replIncremental:
		msg := fmt.Sprintf("Incremental from @%s (found on both sides).", p.Base)
		if lastSnap != "" && lastSnap != p.Base {
			msg += fmt.Sprintf(" The remembered last snapshot @%s is not on both sides anymore.", lastSnap)
		}
		send(msg)
		return p, nil
	}
	cerr := &ReplicationConfirmError{Kind: p.Kind, Dest: dst, Base: p.Base, Destroy: p.Destroy, Used: p.Used, Children: children}
	if !allowDestroy {
		return replPlan{}, cerr
	}
	send("Confirmed: " + strings.TrimSuffix(strings.SplitN(cerr.Error(), " Nothing was", 2)[0], "."))
	switch p.Kind {
	case ReplConfirmDiverged:
		for _, n := range p.Destroy {
			args := []string{"destroy"}
			if recursive {
				args = append(args, "-r")
			}
			if out, err := replRunner(target, append(args, dst+"@"+n)...); err != nil {
				return replPlan{}, fmt.Errorf("delete %s@%s: %s", dst, n, firstLine(out, err))
			}
			send("Deleted " + dst + "@" + n)
		}
		send(fmt.Sprintf("Incremental from @%s.", p.Base))
		return replPlan{Mode: replIncremental, Base: p.Base}, nil
	case ReplConfirmNoCommon:
		// Children's snapshots too: a full -R stream refuses them.
		out, err := replRunner(target, "list", "-H", "-o", "name", "-t", "snapshot", "-r", dst)
		if err != nil {
			return replPlan{}, fmt.Errorf("list snapshots of %s: %s", dst, firstLine(out, err))
		}
		n := 0
		for _, s := range strings.Fields(out) {
			if !strings.Contains(s, "@") {
				continue
			}
			if o, err := replRunner(target, "destroy", s); err != nil {
				return replPlan{}, fmt.Errorf("delete %s: %s", s, firstLine(o, err))
			}
			n++
		}
		send(fmt.Sprintf("Deleted %d snapshot%s on the destination: full send.", n, replPlural(n)))
	default:
		send("Replacing the destination's contents: full send.")
	}
	restore, err := replClearDestination(target, src, dst, len(children) > 0, send)
	if err != nil {
		return replPlan{}, err
	}
	return replPlan{Mode: replFull, Restore: restore, Cleared: true}, nil
}

// ReplDestHoldsSource: dst is src itself or a dataset above it on the same
// host. Replacing it would delete the source.
func ReplDestHoldsSource(src, dst string) bool {
	return src == dst || strings.HasPrefix(src, dst+"/")
}

// replCheckReplaceable reports whether an existing destination may be removed
// for a full send, and returns the datasets below it, which would go too. They
// are accepted only as leftovers of the same recursive replication: each must
// also exist under the source. Anything else (a folder of backups picked by
// mistake, another replication's copy) is refused, confirmed or not.
func replCheckReplaceable(target, src, dst string, recursive bool) ([]string, error) {
	if target == "" && ReplDestHoldsSource(src, dst) {
		return nil, fmt.Errorf("%s holds the source %s, so it cannot be replaced by a copy of it. Nothing was deleted. Choose another destination", dst, src)
	}
	below := func(target, ds string) ([]string, error) {
		out, err := replRunner(target, "list", "-H", "-o", "name", "-t", "filesystem,volume", "-r", ds)
		if err != nil {
			return nil, fmt.Errorf("list the datasets below %s: %s", ds, firstLine(out, err))
		}
		var l []string
		for _, n := range strings.Split(out, "\n") {
			if n = strings.TrimSpace(n); strings.HasPrefix(n, ds+"/") {
				l = append(l, n)
			}
		}
		return l, nil
	}
	children, err := below(target, dst)
	if err != nil || len(children) == 0 {
		return nil, err
	}
	onSource := map[string]bool{}
	if recursive {
		list, err := below("", src)
		if err != nil {
			return nil, err
		}
		for _, n := range list {
			onSource[strings.TrimPrefix(n, src)] = true
		}
	}
	var foreign []string
	for _, n := range children {
		if !onSource[strings.TrimPrefix(n, dst)] {
			foreign = append(foreign, n)
		}
	}
	if len(foreign) > 0 {
		return nil, fmt.Errorf("%s contains other datasets (%s) that a full copy of %s would delete. Nothing was deleted. Choose a destination name that does not exist yet, for example %s/%s",
			dst, strings.Join(firstN(foreign, 5), ", "), src, dst, src[strings.LastIndex(src, "/")+1:])
	}
	return children, nil
}

// replSourceEncrypted reports whether the source is sent raw (-w). A var so
// tests need no real dataset.
var replSourceEncrypted = datasetIsEncrypted

// replKeepOffProps are never copied onto the received dataset: they are
// fixed at creation (encryption) or belong to the removed one's key.
var replKeepOffProps = map[string]bool{
	"encryption": true, "keyformat": true, "keylocation": true, "pbkdf2iters": true,
}

// replClearDestination removes an existing destination that a full send is
// about to replace — it is empty, or the user confirmed replacing it — and
// returns the properties set on it by hand, to put back after the receive.
//
// ZFS can overwrite an existing dataset with a full stream (receive -F) only
// when no encryption is involved: an encrypted destination, or a raw stream
// from an encrypted source, is refused with "zfs receive -F cannot be used
// to destroy an encrypted filesystem…" (#211), so a destination created
// beforehand on an encrypted backup pool failed every first run. Receiving
// into a name that does not exist works in every case.
//
// Datasets below it are removed only withChildren (see replCheckReplaceable);
// otherwise "destroy" runs without -r, so ZFS itself refuses to delete
// anything that appeared meanwhile.
func replClearDestination(target, src, dst string, withChildren bool, send func(string)) ([][2]string, error) {
	out, err := replRunner(target, "get", "-H", "-p", "-o", "value", "encryption,encryptionroot", dst)
	if err != nil {
		return nil, fmt.Errorf("check the destination %s: %s", dst, firstLine(out, err))
	}
	f := strings.Fields(out)
	if len(f) >= 2 && f[0] != "off" && f[1] == dst && !replSourceEncrypted(src) {
		// The received copy would not carry this key (and would be plain
		// text under an unencrypted parent): never swap it silently.
		return nil, fmt.Errorf("%s is encrypted with its own key, so ZFS cannot replace it with a copy of the source. Nothing was deleted. Delete %s (or choose a destination name that does not exist yet) and run again: the replication creates it, encrypted like its parent", dst, dst)
	}
	out, err = replRunner(target, "get", "-H", "-p", "-s", "local", "-o", "property,value", "all", dst)
	if err != nil {
		return nil, fmt.Errorf("read the settings of %s: %s", dst, firstLine(out, err))
	}
	var keep [][2]string
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		kv := strings.SplitN(l, "\t", 2)
		if len(kv) != 2 || replKeepOffProps[kv[0]] {
			continue
		}
		keep = append(keep, [2]string{kv[0], kv[1]})
	}
	args := []string{"destroy"}
	if withChildren {
		args = append(args, "-r")
	} else if !strings.Contains(dst, "/") {
		// A pool's root dataset cannot be removed; receive -F overwrites it.
		return keep, nil
	}
	if out, err := replRunner(target, append(args, dst)...); err != nil {
		msg := firstLine(out, err)
		if strings.Contains(msg, "busy") {
			return nil, fmt.Errorf("%s is in use (a share, a terminal or a program has it open), so it cannot be replaced by a copy of the source: %s. Close what uses it and run again", dst, msg)
		}
		return nil, fmt.Errorf("remove the empty destination %s before the full send: %s", dst, msg)
	}
	send(fmt.Sprintf("Removed %s so the full copy is received as a new dataset.", dst))
	return keep, nil
}

// replUndoClear runs when a full send failed after its destination was
// removed: the (empty) destination is created again with the properties set on
// it by hand, so the next run finds it as the user left it. Best effort.
func replUndoClear(target, dst string, plan replPlan, send func(string)) {
	if !plan.Cleared || len(plan.Restore) == 0 {
		return
	}
	if d, err := replInspectDest(target, dst); err != nil {
		return // unreachable: nothing can be done now
	} else if d.Exists {
		replRestoreProps(target, dst, plan.Restore, send)
		return
	}
	args := []string{"create"}
	for _, kv := range plan.Restore {
		if kv[0] == "volsize" {
			return // a volume: the next full send creates it
		}
		args = append(args, "-o", kv[0]+"="+kv[1])
	}
	if out, err := replRunner(target, append(args, dst)...); err != nil {
		send(fmt.Sprintf("Could not create %s again with its settings: %s", dst, firstLine(out, err)))
		return
	}
	send(fmt.Sprintf("The copy failed: %s was created again, empty, with its settings.", dst))
}

// replRestoreProps puts back, on the received destination, the properties
// replClearDestination saved. Best effort: a value the new dataset refuses
// is reported in the log, it does not fail a replication that worked.
func replRestoreProps(target, dst string, props [][2]string, send func(string)) {
	for _, kv := range props {
		if out, err := replRunner(target, "set", kv[0]+"="+kv[1], dst); err != nil {
			send(fmt.Sprintf("Could not restore %s=%s on %s: %s", kv[0], kv[1], dst, firstLine(out, err)))
			continue
		}
		send(fmt.Sprintf("Restored %s=%s on %s", kv[0], kv[1], dst))
	}
}
