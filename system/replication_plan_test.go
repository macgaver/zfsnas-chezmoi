package system

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func snaps(s ...string) []replSnap {
	var out []replSnap
	for _, x := range s {
		n, g, _ := strings.Cut(x, ":")
		out = append(out, replSnap{Name: n, GUID: g})
	}
	return out
}

func TestPlanReplication(t *testing.T) {
	src := snaps("a:1", "b:2", "c:3", "d:4")
	cases := []struct {
		name     string
		dst      replDest
		send     string
		mode     string
		base     string
		kind     string
		destroys string
	}{
		{"no destination", replDest{}, "d", replFull, "", "", ""},
		{"empty destination", replDest{Exists: true, Used: 98304}, "d", replFull, "", "", ""},
		{"data, no snapshot", replDest{Exists: true, Used: 5 << 30}, "d", replBlocked, "", ReplConfirmNotEmpty, ""},
		// The reporter's case: state lost after a reinstall, both sides share b and c.
		{"common snapshots", replDest{Exists: true, Snaps: snaps("a:1", "b:2", "c:3")}, "d", replIncremental, "c", "", ""},
		// Matched on GUID, not name (renamed on the destination).
		{"renamed on destination", replDest{Exists: true, Snaps: snaps("x:2")}, "d", replIncremental, "b", "", ""},
		{"already sent", replDest{Exists: true, Snaps: snaps("c:3", "d:4")}, "d", replUpToDate, "d", "", ""},
		{"new snapshot not made yet", replDest{Exists: true, Snaps: snaps("c:3", "d:4")}, "", replIncremental, "d", "", ""},
		{"destination diverged", replDest{Exists: true, Snaps: snaps("b:2", "z:99", "y:98")}, "d", replBlocked, "b", ReplConfirmDiverged, "z,y"},
		{"nothing in common", replDest{Exists: true, Snaps: snaps("p:7", "q:8")}, "d", replBlocked, "", ReplConfirmNoCommon, "p,q"},
	}
	for _, c := range cases {
		p := planReplication(src, c.dst, c.send)
		if p.Mode != c.mode || p.Base != c.base || p.Kind != c.kind || strings.Join(p.Destroy, ",") != c.destroys {
			t.Errorf("%s: got %+v", c.name, p)
		}
	}
}

// fakeZFS answers zfs list/destroy for a local source and a destination
// reached as "dst" (or locally when target is "").
type fakeZFS struct {
	src, dst  []replSnap
	dstExists bool
	dstUsed   int64
	children  []string // extra snapshots under the destination (recursive)
	cmds      []string
	sshErr    bool
	encrypt   string   // destination "encryption\tencryptionroot" ("" = off)
	local     string   // destination properties set by hand, "prop\tvalue" lines
	below     []string // datasets below the source or destination, full names
	busy      bool     // destroying the destination dataset fails: in use
}

func (f *fakeZFS) run(target string, args ...string) (string, error) {
	f.cmds = append(f.cmds, target+"|"+strings.Join(args, " "))
	if target != "" && f.sshErr {
		return "ssh: connect to host x port 22: Connection refused\n", errors.New("exit status 255")
	}
	ds := args[len(args)-1]
	switch {
	case args[0] == "destroy":
		if f.busy && !strings.Contains(ds, "@") {
			return "cannot unmount '/" + ds + "': pool or dataset is busy\n", errors.New("exit status 1")
		}
		return "", nil
	case args[0] == "set":
		return "", nil
	case args[0] == "get" && strings.Contains(strings.Join(args, " "), "encryptionroot"):
		if f.encrypt == "" {
			return "off\n-\n", nil
		}
		e, r, _ := strings.Cut(f.encrypt, "\t")
		return e + "\n" + r + "\n", nil
	case args[0] == "get":
		return f.local, nil
	case strings.Contains(strings.Join(args, " "), "-o name,used"):
		if !f.dstExists {
			return "cannot open '" + ds + "': dataset does not exist\n", errors.New("exit status 1")
		}
		return fmt.Sprintf("%s\t%d\n", ds, f.dstUsed), nil
	case strings.Contains(strings.Join(args, " "), "-t filesystem,volume"):
		var b strings.Builder
		for _, n := range append([]string{ds}, f.below...) {
			if n == ds || strings.HasPrefix(n, ds+"/") {
				b.WriteString(n + "\n")
			}
		}
		return b.String(), nil
	case strings.Contains(strings.Join(args, " "), "-r"):
		var b strings.Builder
		for _, s := range f.dst {
			b.WriteString(ds + "@" + s.Name + "\n")
		}
		for _, c := range f.children {
			b.WriteString(c + "\n")
		}
		return b.String(), nil
	}
	list := f.src
	if ds == "back/dst" {
		list = f.dst
	}
	var b strings.Builder
	for _, s := range list {
		fmt.Fprintf(&b, "%s@%s\t%s\n", ds, s.Name, s.GUID)
	}
	return b.String(), nil
}

func withFakeZFS(t *testing.T, f *fakeZFS) {
	old, oldEnc := replRunner, replSourceEncrypted
	replRunner = f.run
	replSourceEncrypted = func(string) bool { return false } // no real zfs in tests
	t.Cleanup(func() { replRunner, replSourceEncrypted = old, oldEnc })
}

func (f *fakeZFS) destroyed() []string {
	var out []string
	for _, c := range f.cmds {
		if _, a, _ := strings.Cut(c, "|"); strings.HasPrefix(a, "destroy") {
			out = append(out, a)
		}
	}
	return out
}

func TestReplPrepare_NeverDeletesWithoutConfirmation(t *testing.T) {
	f := &fakeZFS{src: snaps("a:1", "b:2"), dst: snaps("p:7", "q:8"), dstExists: true}
	withFakeZFS(t, f)
	var log []string
	say := func(s string) { log = append(log, s) }
	_, err := replPrepare("root@h", "tank/src", "back/dst", "b", "", false, false, say)
	var c *ReplicationConfirmError
	if !errors.As(err, &c) || c.Kind != ReplConfirmNoCommon || len(c.Destroy) != 2 {
		t.Fatalf("err %v", err)
	}
	if !strings.Contains(err.Error(), "Nothing was deleted") {
		t.Fatalf("message %q", err)
	}
	if d := f.destroyed(); len(d) != 0 {
		t.Fatalf("deleted without confirmation: %v", d)
	}
	// Confirmed: every destination snapshot goes, children's too, then a full send.
	f.children = []string{"back/dst/child@p"}
	f.below = []string{"back/dst/child", "tank/src/child"}
	p, err := replPrepare("root@h", "tank/src", "back/dst", "b", "", true, true, say)
	if err != nil || p.Mode != replFull {
		t.Fatalf("%+v %v", p, err)
	}
	if d := strings.Join(f.destroyed(), ","); d != "destroy back/dst@p,destroy back/dst@q,destroy back/dst/child@p,destroy -r back/dst" {
		t.Fatalf("destroyed %s", d)
	}
}

func TestReplPrepare_Diverged(t *testing.T) {
	f := &fakeZFS{src: snaps("a:1", "b:2", "c:3"), dst: snaps("a:1", "b:2", "z:99"), dstExists: true}
	withFakeZFS(t, f)
	if _, err := replPrepare("root@h", "tank/src", "back/dst", "c", "", true, false, func(string) {}); err == nil || len(f.destroyed()) != 0 {
		t.Fatalf("err %v, %v", err, f.destroyed())
	}
	p, err := replPrepare("root@h", "tank/src", "back/dst", "c", "", true, true, func(string) {})
	if err != nil || p.Mode != replIncremental || p.Base != "b" {
		t.Fatalf("%+v %v", p, err)
	}
	if d := strings.Join(f.destroyed(), ","); d != "destroy -r back/dst@z" {
		t.Fatalf("destroyed %s", d)
	}
}

// The reporter's case: LastSnap lost, both sides still share snapshots.
func TestReplPrepare_LostStateUsesCommonSnapshot(t *testing.T) {
	f := &fakeZFS{src: snaps("a:1", "b:2", "c:3"), dst: snaps("a:1", "b:2"), dstExists: true}
	withFakeZFS(t, f)
	var log []string
	p, err := replPrepare("root@h", "tank/src", "back/dst", "c", "", false, false, func(s string) { log = append(log, s) })
	if err != nil || p.Mode != replIncremental || p.Base != "b" || len(f.destroyed()) != 0 {
		t.Fatalf("%+v %v %v", p, err, f.destroyed())
	}
	// A stale hint is reported, not used.
	log = nil
	p, _ = replPrepare("root@h", "tank/src", "back/dst", "c", "a", false, false, func(s string) { log = append(log, s) })
	if p.Base != "b" || !strings.Contains(strings.Join(log, "\n"), "@a is not on both sides") {
		t.Fatalf("%+v %v", p, log)
	}
}

// An unreachable destination is an error, never a full send.
func TestReplPrepare_UnreachableDestination(t *testing.T) {
	f := &fakeZFS{src: snaps("a:1"), sshErr: true}
	withFakeZFS(t, f)
	_, err := replPrepare("root@h", "tank/src", "back/dst", "a", "", false, true, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "Connection refused") || len(f.destroyed()) != 0 {
		t.Fatalf("err %v", err)
	}
}

func TestReplPrepare_FreshDestination(t *testing.T) {
	f := &fakeZFS{src: snaps("a:1")}
	withFakeZFS(t, f)
	p, err := replPrepare("", "tank/src", "back/dst", "a", "", false, false, func(string) {})
	if err != nil || p.Mode != replFull {
		t.Fatalf("%+v %v", p, err)
	}
}

func withSourceEncrypted(t *testing.T, enc bool) {
	old := replSourceEncrypted
	replSourceEncrypted = func(string) bool { return enc }
	t.Cleanup(func() { replSourceEncrypted = old })
}

func (f *fakeZFS) ran(prefix string) []string {
	var out []string
	for _, c := range f.cmds {
		if _, a, _ := strings.Cut(c, "|"); strings.HasPrefix(a, prefix) {
			out = append(out, a)
		}
	}
	return out
}

// #211: an existing empty destination is removed before the full send (ZFS
// refuses to overwrite it when encryption is involved) and the settings set
// on it by hand are kept for the received copy.
func TestReplPrepare_EmptyDestinationIsRecreated(t *testing.T) {
	withSourceEncrypted(t, false)
	f := &fakeZFS{src: snaps("a:1"), dstExists: true, dstUsed: 98304,
		encrypt: "aes-256-gcm\tback", local: "quota\t1099511627776\ncompression\tzstd\nkeylocation\tprompt\n"}
	withFakeZFS(t, f)
	p, err := replPrepare("", "tank/src", "back/dst", "a", "", false, false, func(string) {})
	if err != nil || p.Mode != replFull {
		t.Fatalf("%+v %v", p, err)
	}
	if d := strings.Join(f.destroyed(), ","); d != "destroy back/dst" {
		t.Fatalf("destroyed %s", d)
	}
	want := [][2]string{{"quota", "1099511627776"}, {"compression", "zstd"}}
	if fmt.Sprint(p.Restore) != fmt.Sprint(want) {
		t.Fatalf("restore %v, want %v (key properties stay off)", p.Restore, want)
	}
	replRestoreProps("", "back/dst", p.Restore, func(string) {})
	if s := strings.Join(f.ran("set"), ","); s != "set quota=1099511627776 back/dst,set compression=zstd back/dst" {
		t.Fatalf("set %s", s)
	}
}

// A destination with its own key is never swapped for a copy that would not
// carry it; nothing is deleted.
func TestReplPrepare_OwnEncryptionRootRefused(t *testing.T) {
	withSourceEncrypted(t, false)
	f := &fakeZFS{src: snaps("a:1"), dstExists: true, dstUsed: 98304, encrypt: "aes-256-gcm\tback/dst"}
	withFakeZFS(t, f)
	_, err := replPrepare("", "tank/src", "back/dst", "a", "", false, false, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "its own key") || len(f.destroyed()) != 0 {
		t.Fatalf("err %v destroyed %v", err, f.destroyed())
	}
	// A raw send brings the source's own encryption: then it may go.
	withSourceEncrypted(t, true)
	if _, err := replPrepare("", "tank/src", "back/dst", "a", "", false, false, func(string) {}); err != nil {
		t.Fatal(err)
	}
}

func TestReplPrepare_BusyDestinationExplained(t *testing.T) {
	withSourceEncrypted(t, false)
	f := &fakeZFS{src: snaps("a:1"), dstExists: true, dstUsed: 98304, busy: true}
	withFakeZFS(t, f)
	_, err := replPrepare("", "tank/src", "back/dst", "a", "", false, false, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "is in use") {
		t.Fatalf("err %v", err)
	}
}

// A destination that does not exist is left to the receive: nothing to clear.
func TestReplPrepare_MissingDestinationNotTouched(t *testing.T) {
	f := &fakeZFS{src: snaps("a:1")}
	withFakeZFS(t, f)
	if _, err := replPrepare("", "tank/src", "back/dst", "a", "", false, false, func(string) {}); err != nil || len(f.ran("get")) != 0 || len(f.destroyed()) != 0 {
		t.Fatalf("err %v cmds %v", err, f.cmds)
	}
}

// A destination holding anything but leftovers of this same replication is
// never replaced, confirmed or not, and nothing is deleted before the refusal.
func TestReplPrepare_ForeignDatasetsRefused(t *testing.T) {
	withSourceEncrypted(t, false)
	for _, tc := range []struct {
		name      string
		used      int64
		recursive bool
		dst       []replSnap
		below     []string
	}{
		{"nearly empty folder", 300000, false, nil, []string{"back/dst/other"}},
		{"big folder", 9e11, false, nil, []string{"back/dst/other"}},
		{"own snapshots", 9e11, false, snaps("p:7"), []string{"back/dst/other"}},
		{"recursive, not on the source", 9e11, true, snaps("p:7"), []string{"back/dst/a", "back/dst/other", "tank/src/a"}},
		{"not recursive, same names", 9e11, false, nil, []string{"back/dst/a", "tank/src/a"}},
	} {
		for _, allow := range []bool{false, true} {
			f := &fakeZFS{src: snaps("a:1"), dst: tc.dst, dstExists: true, dstUsed: tc.used, below: tc.below}
			withFakeZFS(t, f)
			_, err := replPrepare("", "tank/src", "back/dst", "a", "", tc.recursive, allow, func(string) {})
			var c *ReplicationConfirmError
			if err == nil || errors.As(err, &c) || !strings.Contains(err.Error(), "contains other datasets") || len(f.destroyed()) != 0 {
				t.Errorf("%s allow=%v: err %v destroyed %v", tc.name, allow, err, f.destroyed())
			}
		}
	}
}

func TestReplPrepare_DestinationHoldsSourceRefused(t *testing.T) {
	withSourceEncrypted(t, false)
	f := &fakeZFS{src: snaps("a:1"), dstExists: true, dstUsed: 9e11}
	withFakeZFS(t, f)
	_, err := replPrepare("", "back/dst/data", "back/dst", "b", "", true, true, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "holds the source") || len(f.destroyed()) != 0 {
		t.Fatalf("err %v destroyed %v", err, f.destroyed())
	}
	if ReplDestHoldsSource("tank/ab", "tank/a") || !ReplDestHoldsSource("tank/a", "tank/a") || !ReplDestHoldsSource("tank/a", "tank") {
		t.Fatal("ReplDestHoldsSource")
	}
}

// A recursive replication may replace its own leftovers, but only confirmed.
func TestReplPrepare_OwnChildrenNeedConfirmation(t *testing.T) {
	withSourceEncrypted(t, false)
	f := &fakeZFS{src: snaps("a:1"), dstExists: true, dstUsed: 200000, below: []string{"back/dst/c", "tank/src/c"}}
	withFakeZFS(t, f)
	_, err := replPrepare("", "tank/src", "back/dst", "a", "", true, false, func(string) {})
	var c *ReplicationConfirmError
	if !errors.As(err, &c) || len(c.Children) != 1 || !strings.Contains(err.Error(), "back/dst/c") || len(f.destroyed()) != 0 {
		t.Fatalf("err %v destroyed %v", err, f.destroyed())
	}
	if _, err := replPrepare("", "tank/src", "back/dst", "a", "", true, true, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if d := strings.Join(f.destroyed(), ","); d != "destroy -r back/dst" {
		t.Fatalf("destroyed %s", d)
	}
}

// A failed copy leaves the destination as the user had set it up.
func TestReplUndoClear(t *testing.T) {
	f := &fakeZFS{}
	withFakeZFS(t, f)
	p := replPlan{Mode: replFull, Cleared: true, Restore: [][2]string{{"quota", "1000"}, {"compression", "zstd"}}}
	replUndoClear("", "back/dst", p, func(string) {})
	if s := strings.Join(f.ran("create"), ","); s != "create -o quota=1000 -o compression=zstd back/dst" {
		t.Fatalf("ran %s", s)
	}
	p.Cleared = false
	f.cmds = nil
	if replUndoClear("", "back/dst", p, func(string) {}); len(f.cmds) != 0 {
		t.Fatalf("ran %v", f.cmds)
	}
}
