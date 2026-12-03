package system

import (
	"testing"
	"time"

	"zfsnas/internal/webproxy"
)

func TestWebProxySessions(t *testing.T) {
	dir := t.TempDir()
	wpSess, wpSessDir = nil, ""
	c := &webproxy.Config{Users: []webproxy.User{{Username: "anna", Enabled: true, Hosts: []string{"photos"}, PasswordChangedAt: time.Now().Add(-time.Hour)}}}
	tok := WebProxyNewSession(dir, "anna", "photos", "203.0.113.5", false)
	if u, ok := WebProxyCheckSession(dir, c, tok, "photos"); !ok || u != "anna" {
		t.Fatal("fresh session must be valid")
	}
	if _, ok := WebProxyCheckSession(dir, c, tok, "files"); ok {
		t.Error("a session is for one address only")
	}
	if _, ok := WebProxyCheckSession(dir, c, "x", "photos"); ok {
		t.Error("garbage token accepted")
	}
	// Persisted (portal restart keeps people signed in).
	wpSess, wpSessDir = nil, ""
	if _, ok := WebProxyCheckSession(dir, c, tok, "photos"); !ok {
		t.Error("sessions must survive a restart")
	}
	// 2FA now required: a session made without the code ends.
	c.Users[0].Require2FA = true
	if _, ok := WebProxyCheckSession(dir, c, tok, "photos"); ok {
		t.Error("turning 2FA on must end sessions made without a code")
	}
	tok2 := WebProxyNewSession(dir, "anna", "photos", "203.0.113.5", true)
	if _, ok := WebProxyCheckSession(dir, c, tok2, "photos"); !ok {
		t.Error("a session with the code stays valid")
	}
	// Password change ends it.
	c.Users[0].PasswordChangedAt = time.Now().Add(time.Second)
	if _, ok := WebProxyCheckSession(dir, c, tok2, "photos"); ok {
		t.Error("a password change must end sessions")
	}
	// Right removed / user disabled.
	c.Users[0].PasswordChangedAt = time.Now().Add(-time.Hour)
	tok3 := WebProxyNewSession(dir, "anna", "photos", "", true)
	c.Users[0].Hosts = nil
	if _, ok := WebProxyCheckSession(dir, c, tok3, "photos"); ok {
		t.Error("losing the right must end sessions")
	}
	// Sign out everywhere.
	c.Users[0].Hosts = []string{"photos"}
	tok4 := WebProxyNewSession(dir, "anna", "photos", "", true)
	if n := WebProxyEndUserSessions(dir, "anna"); n < 1 {
		t.Error("end user sessions")
	}
	if _, ok := WebProxyCheckSession(dir, c, tok4, "photos"); ok {
		t.Error("session still valid after sign-out everywhere")
	}
}

func TestWebProxyPending(t *testing.T) {
	tok := WebProxyNewPending(WPPending{User: "anna", Host: "photos"})
	if _, ok := WebProxyPending(tok, "files"); ok {
		t.Error("pending is per address")
	}
	for i := 1; i < wpPendingTries; i++ {
		if !WebProxyPendingFail(tok) {
			t.Fatalf("ended too early at %d", i)
		}
	}
	if WebProxyPendingFail(tok) {
		t.Error("must end after the last try")
	}
	if _, ok := WebProxyPending(tok, "photos"); ok {
		t.Error("ended pending still usable")
	}
}

func TestWebProxyAuthKey(t *testing.T) {
	dir := t.TempDir()
	wpAuthKey = ""
	k, err := WebProxyAuthKey(dir)
	if err != nil || len(k) != 64 {
		t.Fatalf("key %q %v", k, err)
	}
	wpAuthKey = ""
	if k2, _ := WebProxyAuthKey(dir); k2 != k {
		t.Error("the key must be stable across restarts")
	}
	wrong := k[:63] + map[bool]string{true: "1", false: "0"}[k[63] == '0'] // differs from k in its last character
	if !WebProxyAuthKeyOK(dir, k) || WebProxyAuthKeyOK(dir, wrong) || WebProxyAuthKeyOK(dir, "") {
		t.Error("key comparison")
	}
}
