package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zfsnas/internal/config"
	"zfsnas/system"
)

func TestPortalCertFileName(t *testing.T) {
	for in, want := range map[string]string{
		"znas40.example.org":                          "le-znas40-example-org",
		"a-very-long-hostname.with.a.long.domain.org": "le-a-very-long-hostname-with-a-long-dom",
	} {
		got := portalCertFileName(in)
		if got != want || !validCertName.MatchString(got) {
			t.Errorf("portalCertFileName(%q) = %q (valid=%v), want %q", in, got, validCertName.MatchString(got), want)
		}
	}
}

func TestWPPortalHMACBindsActionAndSubject(t *testing.T) {
	s := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	a := wpPortalHMAC(s, "fetch", "x.example.org", 100, "n")
	if a != wpPortalHMAC(s, "fetch", "x.example.org", 100, "n") {
		t.Fatal("not deterministic")
	}
	for _, b := range []string{
		wpPortalHMAC(s, "request", "x.example.org", 100, "n"), // another action
		wpPortalHMAC(s, "fetch", "y.example.org", 100, "n"),   // another name
		wpPortalHMAC(s, "fetch", "x.example.org", 101, "n"),
		wpPortalHMAC("ff"+s[2:], "fetch", "x.example.org", 100, "n"),
	} {
		if a == b {
			t.Error("HMAC must bind action, subject, time and key")
		}
	}
}

func TestPinGroupsAcceptAnnouncedCertificates(t *testing.T) {
	system.SetPinGroups([][]string{{"new1", "old1", "older1"}, {"p2"}})
	if !system.PinAccepts("old1", "new1") || !system.PinAccepts("new1", "older1") {
		t.Error("a link accepts its current and previous certificates, whichever was pinned")
	}
	if system.PinAccepts("p2", "new1") || system.PinAccepts("unknown", "new1") {
		t.Error("another link's certificate must never be accepted")
	}
}

// A fingerprint claimed by two links matches only itself: no link can widen
// what is accepted for another link's pin.
func TestPinGroupsCollisionNeverWidens(t *testing.T) {
	// Link A pins X; link B (malicious) also lists X next to its own real one.
	system.SetPinGroups([][]string{{"X"}, {"X", "Breal"}})
	if system.PinAccepts("X", "Breal") {
		t.Fatal("B's certificate accepted for A's pin")
	}
	system.SetPinGroups([][]string{{"X", "Breal"}, {"X"}}) // order must not matter
	if system.PinAccepts("X", "Breal") {
		t.Fatal("B's certificate accepted for A's pin (other order)")
	}
	if system.PinAccepts("Breal", "X") {
		t.Fatal("the shared fingerprint must not be accepted through B either")
	}
}

func announce(t *testing.T, appCfg *config.AppConfig, secret, fp string) *httptest.ResponseRecorder {
	t.Helper()
	ts, nonce := time.Now().Unix(), wpRand(12)
	b, _ := json.Marshal(wpPortalReq{Fingerprint: fp, Timestamp: ts, Nonce: nonce, HMAC: wpPortalHMAC(secret, "announce", fp, ts, nonce)})
	rec := httptest.NewRecorder()
	HandleTLSAnnounce(appCfg)(rec, httptest.NewRequest("POST", "/api/interlink/tls-announce", bytes.NewReader(b)))
	return rec
}

func TestTLSAnnounceOnlyAddsAlternateAndRefusesOthersPins(t *testing.T) {
	if err := config.Init(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	a, x := strings.Repeat("a", 64), strings.Repeat("1", 64)
	b, bReal, bNew := strings.Repeat("b", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	appCfg := &config.AppConfig{InterLink: []config.LinkedServer{
		{ID: "A", Hostname: "a", SharedSecret: a, TLSFingerprint: x, URL: "https://192.0.2.1:8443"},
		{ID: "B", Hostname: "b", SharedSecret: b, TLSFingerprint: bReal, URL: "https://192.0.2.2:8443"},
	}}
	// B announces A's fingerprint: refused, nothing changes.
	if rec := announce(t, appCfg, b, x); rec.Code != http.StatusConflict {
		t.Fatalf("announcing another link's certificate: %d %s", rec.Code, rec.Body)
	}
	if appCfg.InterLink[1].TLSFingerprint != bReal || len(appCfg.InterLink[1].TLSFingerprintAlt) != 0 {
		t.Fatalf("B changed: %+v", appCfg.InterLink[1])
	}
	// B announces its own new certificate: an alternate, the pin stays.
	if rec := announce(t, appCfg, b, bNew); rec.Code != 200 {
		t.Fatalf("own announce: %d %s", rec.Code, rec.Body)
	}
	if l := appCfg.InterLink[1]; l.TLSFingerprint != bReal || len(l.TLSFingerprintAlt) != 1 || l.TLSFingerprintAlt[0] != bNew {
		t.Fatalf("announce must only add an alternate: %+v", l)
	}
	if !system.PinAccepts(bReal, bNew) || system.PinAccepts(x, bNew) {
		t.Fatal("B's new certificate: accepted for B only")
	}
	// Seen live: promoted; the old pin stays accepted.
	if !promoteSeenPin(appCfg, "B", bNew) {
		t.Fatal("not promoted")
	}
	if l := appCfg.InterLink[1]; l.TLSFingerprint != bNew || l.TLSFingerprintAlt[0] != bReal {
		t.Fatalf("after promotion: %+v", l)
	}
	// A fingerprint never announced is never promoted.
	if promoteSeenPin(appCfg, "A", strings.Repeat("9", 64)) {
		t.Fatal("an unannounced certificate was promoted")
	}
}

func TestWPPortalNonceReplay(t *testing.T) {
	now := time.Now()
	if !wpPortalNonceFresh("L|n1", now) || wpPortalNonceFresh("L|n1", now.Add(30*time.Second)) {
		t.Fatal("a replayed call must be refused")
	}
	if !wpPortalNonceFresh("L|n1", now.Add(3*time.Minute)) {
		t.Fatal("old nonces are forgotten after the window")
	}
}
