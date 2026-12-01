package system

import (
	"path/filepath"
	"testing"
	"time"
)

func TestGeoDirForRule(t *testing.T) {
	defer func(old string) { geoProxyDir = old }(geoProxyDir)

	cases := []struct {
		name        string
		fwDir       string
		fwRAM       bool
		proxy, want string
	}{
		{"firewall pool dir wins over proxy", "/tank/fwstats", false, "/tank/proxy", "/tank/fwstats/geo"},
		{"firewall pool dir, no proxy (today's behaviour)", "/tank/fwstats", false, "", "/tank/fwstats/geo"},
		{"firewall RAM-only, proxy has a dir: proxy wins", "/run/zfsnas-sdn-stats", true, "/tank/proxy", "/tank/proxy/geo"},
		{"firewall RAM-only, no proxy (today's behaviour)", "/run/zfsnas-sdn-stats", true, "", "/run/zfsnas-sdn-stats/geo"},
		{"no firewall, proxy dir", "", false, "/tank/proxy", "/tank/proxy/geo"},
		{"nobody", "", false, "", ""},
	}
	for _, c := range cases {
		geoProxyDir = c.proxy
		if got := GeoDirFor(c.fwDir, c.fwRAM); got != filepath.Clean(c.want) && !(c.want == "" && got == "") {
			t.Errorf("%s: GeoDirFor(%q,%v) = %q, want %q", c.name, c.fwDir, c.fwRAM, got, c.want)
		}
	}
}

func TestGeoKeeperDue(t *testing.T) {
	now := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	cases := []struct {
		name      string
		fwRunning bool
		dir       string
		last      time.Time
		want      bool
	}{
		{"firewall collector refreshes itself", true, "/tank/p/geo", time.Time{}, false},
		{"no directory anywhere", false, "", time.Time{}, false},
		{"first run", false, "/tank/p/geo", time.Time{}, true},
		{"refreshed 2 h ago", false, "/tank/p/geo", now.Add(-2 * time.Hour), false},
		{"refreshed 25 h ago", false, "/tank/p/geo", now.Add(-25 * time.Hour), true},
	}
	for _, c := range cases {
		if got := geoKeeperDue(c.fwRunning, c.dir, c.last, now); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestRepDirFollowsGeoDir(t *testing.T) {
	defer func(old string) { geoProxyDir = old }(geoProxyDir)
	geoProxyDir = "/tank/proxy"
	// The Firewall collector is not running in tests: status is zero.
	if got, want := RepDirInUse(), "/tank/proxy/geo/reputation"; got != want {
		t.Fatalf("RepDirInUse = %q, want %q", got, want)
	}
	geoProxyDir = ""
	if got := RepDirInUse(); got != "" {
		t.Fatalf("RepDirInUse with nothing configured = %q, want empty", got)
	}
}
