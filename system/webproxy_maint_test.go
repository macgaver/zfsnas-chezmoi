package system

import (
	"context"
	"testing"
	"time"
	"zfsnas/internal/webproxy"
)

func TestParseWebProxyUpdate(t *testing.T) {
	out := "before:1.26.3-3\nReading package lists...\n3 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\nafter:1.26.3-3+deb13u1\n"
	if got, want := parseWebProxyUpdate(out), "nginx 1.26.3-3 → 1.26.3-3+deb13u1, 4 packages updated"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	out = "before:1.26.3-3\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\nafter:1.26.3-3\n"
	if got, want := parseWebProxyUpdate(out), "nginx 1.26.3-3 (already up to date), no package updated"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	out = "before:1.26.3-3\n1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\nafter:1.26.3-3\n"
	if got, want := parseWebProxyUpdate(out), "nginx 1.26.3-3 (already up to date), 1 package updated"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestWebProxyUpdateDue(t *testing.T) {
	at := func(h int) time.Time { return time.Date(2026, 12, 2, h, 10, 0, 0, time.Local) }
	if webProxyUpdateDue(time.Time{}, at(14)) {
		t.Error("only at night")
	}
	if !webProxyUpdateDue(time.Time{}, at(3)) {
		t.Error("never updated: due at 03:10")
	}
	if webProxyUpdateDue(at(3), at(5)) {
		t.Error("once a night")
	}
	if !webProxyUpdateDue(at(3).Add(-24*time.Hour), at(3)) {
		t.Error("due again the next night")
	}
}

func TestWebProxySyncLeavesUserStoppedProxyAlone(t *testing.T) {
	dir := t.TempDir()
	c, _ := webproxy.Load(dir)
	c.Enabled = true
	if err := webproxy.Save(dir, c); err != nil {
		t.Fatal(err)
	}
	if err := updateWebProxyState(dir, func(s *WebProxyState) { s.UserStopped = true }); err != nil {
		t.Fatal(err)
	}
	old := webProxyIncus
	defer func() { webProxyIncus = old }()
	webProxyIncus = func(args ...string) ([]byte, error) {
		t.Errorf("the container must not be touched while stopped by the user: incus %v", args)
		return nil, nil
	}
	warns, err := WebProxySync(context.Background(), dir, nil)
	if err != nil || len(warns) != 1 {
		t.Errorf("sync while stopped: %v %v", warns, err)
	}
}
