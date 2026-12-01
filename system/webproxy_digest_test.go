package system

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zfsnas/internal/webaccess"
	"zfsnas/internal/webproxy"
)

func TestThousandsAndCountryLabel(t *testing.T) {
	for in, want := range map[int64]string{0: "0", 999: "999", 1000: "1,000", 1234567: "1,234,567", -4500: "-4,500"} {
		if got := thousands(in); got != want {
			t.Errorf("thousands(%d) = %q, want %q", in, got, want)
		}
	}
	if got := countryLabel("CA"); got != "🇨🇦 Canada" {
		t.Errorf("countryLabel(CA) = %q", got)
	}
	if got := countryLabel("LAN"); !strings.Contains(got, "Home network") {
		t.Errorf("countryLabel(LAN) = %q", got)
	}
}

// The report shows, per web address, accepted and blocked requests by
// country and the signed-in users. DIGEST_OUT=<file> saves it for a look.
func TestWebProxyDigestPerAddress(t *testing.T) {
	now := time.Date(2026, 12, 7, 8, 0, 0, 0, time.Local)
	conf, stats := t.TempDir(), t.TempDir()
	c := &webproxy.Config{Enabled: true, Settings: webproxy.Settings{StatsDir: stats, RetentionDays: 90},
		Domains: []webproxy.Domain{{Name: "example.org", PublicHTTPSPort: 9443}},
		Hosts: []webproxy.Host{
			{ID: "photos", FQDN: "photos.example.org", Group: "all", RequireLogin: true, Enabled: true},
			{ID: "files", FQDN: "files.example.org", Group: "home", Enabled: true},
		}}
	c.Normalize()
	if err := webproxy.Save(conf, c); err != nil {
		t.Fatal(err)
	}
	day := now.Add(-26 * time.Hour)
	d := webaccess.NewDayRollup(webaccess.DayOf(day))
	add := func(n int, host, ip, cc, city, user string, status int, dec string) {
		for i := 0; i < n; i++ {
			d.Add(&webaccess.Event{Time: day.Add(time.Duration(i) * time.Second), IP: ip, Host: host, Status: status, CC: cc, City: city,
				ASN: 577, Org: "Bell Canada", User: user, Decision: dec, Device: "iPhone", Software: "Safari", Kind: "browser"})
		}
	}
	add(1200, "photos", "203.0.113.5", "CA", "Laval, CA", "anna", 200, "allowed")
	add(300, "photos", "198.51.100.9", "FR", "Paris, FR", "marc", 200, "allowed")
	add(40, "photos", "192.0.2.77", "CN", "Beijing, CN", "", 403, "group")
	add(80, "files", "192.168.2.20", "LAN", "", "", 200, "allowed")
	add(12, "files", "203.0.113.99", "US", "Ashburn, US", "", 403, "group")
	b, _ := json.Marshal(d)
	os.MkdirAll(wpPaths(stats).Rollup, 0755)
	os.WriteFile(filepath.Join(wpPaths(stats).Rollup, d.Date+".json"), b, 0644)
	os.MkdirAll(wpPaths(stats).Visits, 0755)
	v := webaccess.Visit{Start: day, End: day.Add(time.Hour), IP: "203.0.113.5", User: "anna", Hosts: []string{"photos"}, Req: 600}
	vb, _ := json.Marshal(v)
	os.WriteFile(filepath.Join(wpPaths(stats).Visits, d.Date+".jsonl"), append(append(vb, '\n'), append(vb, '\n')...), 0644)

	html, err := WebProxyDigestHTML(conf, now)
	if err != nil {
		t.Fatal(err)
	}
	if p := os.Getenv("DIGEST_OUT"); p != "" {
		os.WriteFile(p, []byte(html), 0644)
	}
	for _, want := range []string{"https://photos.example.org:9443/", "1,540", "🇨🇦 Canada", "🇨🇳 China", "Home network",
		"Signed-in users", "👤 anna", "👤 marc", "Top places", "Top networks", "Devices and apps", "background:#ffffff"} {
		if !strings.Contains(html, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	// photos is listed before files (more requests), files has no user table.
	if strings.Index(html, "photos.example.org") > strings.Index(html, "files.example.org") {
		t.Error("addresses must be sorted by requests")
	}
}
