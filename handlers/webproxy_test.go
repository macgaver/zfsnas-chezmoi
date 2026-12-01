package handlers

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"zfsnas/internal/backup"

	"zfsnas/internal/acme"
	"zfsnas/internal/webproxy"
)

// Every DNS provider the UI offers must be implemented: a listed provider
// that fails at the first certificate is worse than an absent one.
func TestWebProxyProvidersImplemented(t *testing.T) {
	sample := map[string]string{"token": "x", "application_key": "a", "application_secret": "s", "consumer_key": "c",
		"server": "192.0.2.1", "zone": "example.com", "key_name": "k", "key_secret": "aw==",
		"api_key": "k", "secret_key": "s", "access_key": "a"}
	for name := range webproxy.DNSProviders {
		if _, err := acme.NewDNSProvider(name, sample); err != nil {
			t.Errorf("provider %q is offered but not implemented: %v", name, err)
		}
	}
}

func TestWPHostID(t *testing.T) {
	c := &webproxy.Config{Hosts: []webproxy.Host{{ID: "photos"}, {ID: "photos-2"}}}
	for fqdn, want := range map[string]string{
		"photos.example.com": "photos-3",
		"web.pebble.test":    "web",
		"my_site.x.org":      "my-site",
	} {
		if got := wpHostID(c, fqdn); got != want {
			t.Errorf("wpHostID(%q) = %q, want %q", fqdn, got, want)
		}
	}
}

func TestWPPublicHidesHashes(t *testing.T) {
	c := &webproxy.Config{Users: []webproxy.User{{Username: "anna", Hash: "$6$x$y"}}}
	if wpPublic(c).Users[0].Hash != "" || c.Users[0].Hash == "" {
		t.Fatal("API output must drop hashes without touching the config")
	}
}

// Web Proxy calls must run on the NAS being viewed in relay mode, and the
// report scans get the long relay deadline.
func TestWebProxyRelayRules(t *testing.T) {
	for _, p := range []string{"/api/webproxy/status", "/api/webproxy/hosts", "/api/webproxy/jobs/abc", "/api/webproxy/report/summary"} {
		if isRelayBypassed(p) {
			t.Errorf("%s must be forwarded to the viewed peer", p)
		}
	}
	if relayProxyTimeout("/api/webproxy/report/visits") < 2*time.Minute {
		t.Error("report scans need the slow relay deadline")
	}
	if relayProxyTimeout("/api/webproxy/status") > time.Minute {
		t.Error("ordinary calls keep the snappy deadline")
	}
}

func TestWebProxyInBackup(t *testing.T) {
	dir := t.TempDir()
	for rel, body := range map[string]string{
		"webproxy.json": "{}", "webproxy/secret.key": "k", "webproxy/certs/wild.x.org.crt": "c", "webproxy/certs/wild.x.org.key": "k",
		"webproxy/creds/duckdns-x.enc": "e", "webproxy/state.json": "{}", "webproxy/bans.json": "{}", "webproxy/labels.json": "{}",
	} {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(p), 0700)
		os.WriteFile(p, []byte(body), 0600)
	}
	files, err := collectConfigFiles(dir, backup.ExportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"webproxy.json", "webproxy/secret.key", "webproxy/certs/wild.x.org.crt", "webproxy/certs/wild.x.org.key", "webproxy/creds/duckdns-x.enc", "webproxy/labels.json"} {
		if _, ok := files["config/"+want]; !ok {
			t.Errorf("%s missing from the backup", want)
		}
	}
	for _, not := range []string{"webproxy/state.json", "webproxy/bans.json"} {
		if _, ok := files["config/"+not]; ok {
			t.Errorf("%s is the source machine's runtime: must not be exported", not)
		}
	}
}

func TestWebProxyFeatureGate(t *testing.T) {
	dir := t.TempDir()
	old := wpConfig
	wpConfig = dir
	defer func() { wpConfig = old }()
	if wpFeatureOn() {
		t.Fatal("no config: the feature is off")
	}
	webproxy.Save(dir, &webproxy.Config{Enabled: true, Settings: webproxy.Settings{RetentionDays: 90}})
	if !wpFeatureOn() {
		t.Fatal("enabled config: on")
	}
}

func TestWPSecretHeaders(t *testing.T) {
	c := &webproxy.Config{Hosts: []webproxy.Host{{ID: "pve", Options: webproxy.Options{Headers: []webproxy.Header{
		{Name: "Authorization", Value: "Basic c2VjcmV0", Secret: true}, {Name: "X-User", Value: "admin"}}}}}}
	pub := wpPublic(c)
	if h := pub.Hosts[0].Options.Headers; h[0].Value != "" || !h[0].ValueSet || h[1].Value != "admin" {
		t.Fatalf("masking: %+v", h)
	}
	if c.Hosts[0].Options.Headers[0].Value != "Basic c2VjcmV0" {
		t.Fatal("masking changed the stored config")
	}
	back := pub.Hosts[0] // sent back unchanged by the editor
	wpKeepSecretHeaders(&c.Hosts[0], &back)
	if back.Options.Headers[0].Value != "Basic c2VjcmV0" || back.Options.Headers[0].ValueSet {
		t.Fatalf("kept: %+v", back.Options.Headers[0])
	}
	nw := webproxy.Host{Options: webproxy.Options{Headers: []webproxy.Header{{Name: "Authorization", Value: "Basic bmV3", Secret: true, ValueSet: true}}}}
	wpKeepSecretHeaders(&c.Hosts[0], &nw)
	if nw.Options.Headers[0].Value != "Basic bmV3" {
		t.Fatal("a new value must replace the stored one")
	}
}
