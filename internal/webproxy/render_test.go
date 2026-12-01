package webproxy

import (
	"errors"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// A SHA-512-crypt hash of "correct horse battery" (test data only).
const testHash = "$6$saltsaltsalt$7EoZp5YhBV7m1xoe2rDLTn4b1CoWEU/3lw5WlArIZwNWo0kUSTOYdrnEKjWtXAQJt.kUBCRtE1Gq8uOr34WdW/"

func sampleConfig() *Config {
	c := &Config{
		Enabled: true,
		Domains: []Domain{
			{Name: "znas-test.duckdns.org", Challenge: ChallengeDNS01, DNSProvider: "duckdns", Wildcard: true, PublicHTTPSPort: 9443, PublicHTTPPort: 980},
			{Name: "home.example.com", Challenge: ChallengeDNS01, DNSProvider: "cloudflare", Wildcard: true, BehindCloudflare: true, CloudflareOnly: true},
		},
		Groups: []AccessGroup{
			{ID: "family", Name: "Family", Allow: []Match{
				{Kind: MatchLAN},
				{Kind: MatchIP, Value: "203.0.113.7", Label: "Mom; return 200 x"}, // label must never reach nginx
				{Kind: MatchCountry, Value: "CA"},
			}, Deny: []Match{{Kind: MatchSubnet, Value: "198.51.100.0/24"}, {Kind: MatchFWGroup, Value: "auto:firehol-level1"}}},
		},
		Hosts: []Host{
			{ID: "photos", FQDN: "photos.znas-test.duckdns.org", Aliases: []string{"pics.znas-test.duckdns.org"},
				Target: Target{Kind: TargetApp, Ref: "immich", Scheme: "http", Port: 2283}, Group: "family",
				RequireLogin: true, BlockReputation: true, Options: Options{MaxBodyMB: -1, HSTS: true}, Enabled: true,
				Notes: "} server { listen 1;"}, // notes must never reach nginx
			{ID: "nas", FQDN: "nas.home.example.com", Target: Target{Kind: TargetPortal, Scheme: "https", Port: 8443, SkipVerify: true},
				Group: GroupHome, Enabled: true, Options: Options{TimeoutS: 60, DisableWebsocket: true}},
			{ID: "offline", FQDN: "old.znas-test.duckdns.org", Target: Target{Kind: TargetInstance, Ref: "ct-old", Scheme: "http", Port: 80},
				Group: GroupAll, Enabled: true},
			{ID: "pending", FQDN: "new.other.znas-test.duckdns.org", Target: Target{Kind: TargetURL, Addr: "192.168.2.50", Scheme: "http", Port: 8080},
				Group: GroupAll, Enabled: true},
			{ID: "disabled", FQDN: "off.znas-test.duckdns.org", Target: Target{Kind: TargetURL, Addr: "192.168.2.51", Scheme: "http", Port: 80},
				Group: GroupAll, Enabled: false},
		},
		Users: []User{
			{Username: "anna", Hash: testHash, Enabled: true, Hosts: []string{"photos"}},
			{Username: "bob", Hash: testHash, Enabled: false, Hosts: []string{"photos"}}, // disabled: not in htpasswd
			{Username: "carl", Hash: testHash, Enabled: true, Hosts: []string{"nas"}},    // other host only
		},
	}
	c.Normalize()
	return c
}

func sampleEnv() RenderEnv {
	pf := func(ss ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	return RenderEnv{
		Gen: "g20261201-1",
		Upstreams: map[string]netip.AddrPort{
			"photos":  netip.MustParseAddrPort("10.43.222.20:2283"),
			"nas":     netip.MustParseAddrPort("10.43.222.1:8443"),
			"pending": netip.MustParseAddrPort("192.168.2.50:8080"),
		},
		CertFor: func(fqdn string) (Cert, bool) {
			switch {
			case strings.Count(fqdn, ".") == 3 && strings.HasSuffix(fqdn, ".znas-test.duckdns.org"):
				return Cert{Name: "wild.znas-test.duckdns.org"}, true // one-level wildcard
			case strings.HasSuffix(fqdn, ".home.example.com"):
				return Cert{Name: "wild.home.example.com"}, true
			}
			return Cert{}, false
		},
		LAN: pf("192.168.2.0/24", "10.43.222.0/24", "fd00:1::/64"),
		CountryCIDRs: func(cc string) ([]netip.Prefix, error) {
			if cc == "CA" {
				return pf("24.48.0.0/14", "142.112.0.0/12", "2001:56b::/32"), nil
			}
			return nil, nil
		},
		FWGroup: func(id string) ([]netip.Prefix, error) {
			return pf("185.220.100.0/22", "185.220.100.0/22" /* dup */), nil
		},
		Cloudflare: pf("173.245.48.0/20", "2400:cb00::/32"),
		Bans:       pf("45.155.205.0/24"),
		Reputation: pf("1.2.3.0/24"),
	}
}

func TestRenderGolden(t *testing.T) {
	r, err := Render(sampleConfig(), sampleEnv())
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for p := range r.Files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var all strings.Builder
	for _, p := range paths {
		all.WriteString("==> " + p + " <==\n" + r.Files[p] + "\n")
	}
	all.WriteString("==> warnings <==\n" + strings.Join(r.Warnings, "\n") + "\n")
	golden := filepath.Join("testdata", "render.golden")
	if *update {
		_ = os.MkdirAll("testdata", 0755)
		if err := os.WriteFile(golden, []byte(all.String()), 0644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run: go test ./internal/webproxy -run Golden -update)", err)
	}
	if all.String() != string(want) {
		t.Errorf("render output changed; inspect with -update and git diff\n%s", firstDiff(string(want), all.String()))
	}
}

func firstDiff(a, b string) string {
	al, bl := strings.Split(a, "\n"), strings.Split(b, "\n")
	for i := 0; i < len(al) && i < len(bl); i++ {
		if al[i] != bl[i] {
			return "line " + strconv.Itoa(i+1) + "\n  want: " + al[i] + "\n  got:  " + bl[i]
		}
	}
	return "lengths differ"
}

func TestRenderSemantics(t *testing.T) {
	r, err := Render(sampleConfig(), sampleEnv())
	if err != nil {
		t.Fatal(err)
	}
	photos := r.Files["servers/photos.conf"]
	nas := r.Files["servers/nas.conf"]
	all := strings.Join(mapValues(r.Files), "\n")

	mustContain := func(name, s string, subs ...string) {
		t.Helper()
		for _, sub := range subs {
			if !strings.Contains(s, sub) {
				t.Errorf("%s: missing %q", name, sub)
			}
		}
	}
	mustNot := func(name, s string, subs ...string) {
		t.Helper()
		for _, sub := range subs {
			if strings.Contains(s, sub) {
				t.Errorf("%s: must not contain %q", name, sub)
			}
		}
	}

	// Free text never reaches nginx.
	mustNot("all files", all, "return 200 x", "listen 1;", "Mom")
	// Public port in the redirect.
	mustContain("photos", photos, "return 301 https://$host:9443$request_uri;", "X-Forwarded-Port 9443;")
	// Order of decisions: ban → group deny → no entry → reputation → login.
	// (photos had "Require login": it now uses "Family + login".)
	order := []string{"$znas_banned", "$znas_g_family_login = deny", "$znas_g_family_login = none", "$znas_reputation", "auth_basic $znas_gr_family_login;"}
	last := -1
	for _, o := range order {
		i := strings.Index(photos, o)
		if i < 0 || i < last {
			t.Errorf("photos: %q missing or out of order", o)
		}
		last = i
	}
	mustContain("photos", photos, "client_max_body_size 0;", "Strict-Transport-Security", "proxy_set_header Authorization $znas_ga_family_login;",
		"proxy_pass http://10.43.222.20:2283;", "server_name photos.znas-test.duckdns.org pics.znas-test.duckdns.org;")
	// Spoofed forwarding headers are not passed on.
	mustContain("photos", photos, "proxy_set_header X-Forwarded-For $remote_addr;")
	mustNot("photos", photos, "$proxy_add_x_forwarded_for")
	// htpasswd: enabled users of that host only.
	if got := r.Files["auth/photos.htpasswd"]; got != "anna:"+testHash+"\n" {
		t.Errorf("photos htpasswd = %q", got)
	}
	// Cloudflare-only domain.
	mustContain("nas", nas, "cloudflare-realip.conf", "$znas_from_cf = 0", "proxy_ssl_verify off;", "proxy_read_timeout 60s;", "Connection \"\";")
	mustNot("nas", nas, "auth_basic", "Strict-Transport-Security", "9443")
	// Offline target → 503, never a proxy_pass.
	mustContain("offline", r.Files["servers/offline.conf"], "return 503 \"This service is unavailable")
	mustNot("offline", r.Files["servers/offline.conf"], "proxy_pass")
	// No certificate (two-level sub-name not covered by the wildcard) → port 80 only.
	mustNot("pending", r.Files["servers/pending.conf"], "listen 443")
	// Disabled host not rendered at all.
	if _, ok := r.Files["servers/disabled.conf"]; ok {
		t.Error("disabled host rendered")
	}
	// One geo per entry, read in order by a map: the first match decides.
	http := r.Files["http.conf"]
	mustContain("http.conf", http, "geo $znas_ge_family_login_0 {", "198.51.100.0/24 1;", "include /etc/nginx/znas.d/g20261201-1/lists/fw-auto_firehol-level1.conf;",
		"geo $znas_ge_home_0 {", "geo $znas_ge_all_0 {", "0.0.0.0/0 1;", "::/0 1;", "203.0.113.7/32 1;",
		"map \"$znas_ge_family_login_0$znas_ge_family_login_1$znas_ge_family_login_2$znas_ge_family_login_3$znas_ge_family_login_4\" $znas_g_family_login {",
		"    \"~^1\" deny;\n    \"~^01\" deny;\n    \"~^001\" auth;\n    \"~^0001\" auth;\n    \"~^00001\" auth;\n",
		"map $znas_g_family_login $znas_gr_family_login {\n    auth \"Sign in\";\n    default off;\n}")
	mustNot("http.conf", http, "$znas_gr_home") // nobody signs in on Home network only
	if strings.Count(r.Files["lists/fw-auto_firehol-level1.conf"], "185.220.100.0/22") != 1 {
		t.Error("duplicate prefixes not merged")
	}
	// Warnings name the problems.
	w := strings.Join(r.Warnings, "\n")
	mustContain("warnings", w, "old.znas-test.duckdns.org: target is offline", "new.other.znas-test.duckdns.org: no certificate yet")
	// Privacy default: no query strings.
	mustNot("main.conf", r.Files["main.conf"], "$request_uri\"'")
	mustContain("main.conf", r.Files["main.conf"], `'"u":"$uri",'`)
}

func TestRenderKeepQuery(t *testing.T) {
	c := sampleConfig()
	c.Settings.KeepQuery = true
	r, err := Render(c, sampleEnv())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.Files["main.conf"], `'"u":"$request_uri",'`) {
		t.Error("KeepQuery not applied")
	}
}

func TestRenderLoginWithoutUsersWarns(t *testing.T) {
	c := sampleConfig()
	c.Users = nil
	r, err := Render(c, sampleEnv())
	if err != nil {
		t.Fatal(err)
	}
	if r.Files["auth/photos.htpasswd"] != "" || !strings.Contains(strings.Join(r.Warnings, "|"), "cannot get in") {
		t.Error("an empty user list must render an empty htpasswd and warn")
	}
}

func TestRenderRefusesInvalid(t *testing.T) {
	c := sampleConfig()
	c.Hosts[0].FQDN = "photos.znas-test.duckdns.org; include /etc/passwd"
	if _, err := Render(c, sampleEnv()); err == nil {
		t.Fatal("an invalid name must stop the render")
	}
	env := sampleEnv()
	env.Gen = "../../etc"
	if _, err := Render(sampleConfig(), env); err == nil {
		t.Fatal("a path-like generation name must be refused")
	}
}

func TestValidate(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(c *Config)
		path   string
	}{
		{"fqdn injection", func(c *Config) { c.Hosts[0].FQDN = "a.znas-test.duckdns.org;x" }, "hosts[0].fqdn"},
		{"fqdn wildcard", func(c *Config) { c.Hosts[0].FQDN = "*.znas-test.duckdns.org" }, "hosts[0].fqdn"},
		{"fqdn uppercase", func(c *Config) { c.Hosts[0].FQDN = "Photos.znas-test.duckdns.org" }, "hosts[0].fqdn"},
		{"fqdn outside domains", func(c *Config) { c.Hosts[0].FQDN = "photos.example.org" }, "hosts[0].fqdn"},
		{"duplicate name via alias", func(c *Config) { c.Hosts[1].Aliases = []string{"photos.znas-test.duckdns.org"} }, "hosts[1].aliases[0]"},
		{"loopback target", func(c *Config) { c.Hosts[3].Target.Addr = "127.0.0.1" }, "hosts[3].target.addr"},
		{"metadata target", func(c *Config) { c.Hosts[3].Target.Addr = "169.254.169.254" }, "hosts[3].target.addr"},
		{"hostname target", func(c *Config) { c.Hosts[3].Target.Addr = "evil.example.com" }, "hosts[3].target.addr"},
		{"bad scheme", func(c *Config) { c.Hosts[0].Target.Scheme = "file" }, "hosts[0].target.scheme"},
		{"bad port", func(c *Config) { c.Hosts[0].Target.Port = 70000 }, "hosts[0].target.port"},
		{"unknown group", func(c *Config) { c.Hosts[0].Group = "nope" }, "hosts[0].group"},
		{"subnet host bits", func(c *Config) { c.Groups[2].Entries[0].Value = "198.51.100.1/24" }, "groups[2].entries[0].value"},
		{"bad country", func(c *Config) { c.Groups[2].Entries[4].Value = "Canada" }, "groups[2].entries[4].value"},
		{"empty group", func(c *Config) { c.Groups[2].Entries = nil }, "groups[2].entries"},
		{"deny only", func(c *Config) { c.Groups[2].Entries = c.Groups[2].Entries[:2] }, "groups[2].entries"},
		{"bad action", func(c *Config) { c.Groups[2].Entries[2].Action = "maybe" }, "groups[2].entries[2].action"},
		{"username with colon", func(c *Config) { c.Users[0].Username = "an:na" }, "users[0].username"},
		{"hash with newline", func(c *Config) { c.Users[0].Hash = testHash + "\nroot:x" }, "users[0].hash"},
		{"plain password as hash", func(c *Config) { c.Users[0].Hash = "secret" }, "users[0].hash"},
		{"user on unknown host", func(c *Config) { c.Users[0].Hosts = []string{"ghost"} }, "users[0].hosts[0]"},
		{"http01 wildcard", func(c *Config) { c.Domains[0].Challenge = ChallengeHTTP01 }, "domains[0].wildcard"},
		{"cf-only without cf", func(c *Config) { c.Domains[1].BehindCloudflare = false }, "domains[1].cloudflare_only"},
		{"retention", func(c *Config) { c.Settings.RetentionDays = 3 }, "settings.retention_days"},
		{"contact on reserved TLD", func(c *Config) { c.ACME.Email = "test@example.invalid" }, "acme_email"},
		{"contact not an address", func(c *Config) { c.ACME.Email = "me" }, "acme_email"},
	}
	if err := Validate(sampleConfig()); err != nil {
		t.Fatalf("sample config must validate: %v", err)
	}
	for _, tc := range cases {
		c := sampleConfig()
		tc.mutate(c)
		err := Validate(c)
		var ve ValidationErrors
		if !errors.As(err, &ve) {
			t.Errorf("%s: expected a validation error, got %v", tc.name, err)
			continue
		}
		found := false
		for _, e := range ve {
			if e.Path == tc.path {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no error at %s (got %v)", tc.name, tc.path, err)
		}
	}
}

func TestNormalizeRestoresBuiltIns(t *testing.T) {
	c := &Config{Groups: []AccessGroup{
		{ID: GroupAll, Name: "hacked", Allow: []Match{{Kind: MatchIP, Value: "1.1.1.1"}}},
		{ID: "x", Name: "X", BuiltIn: true, Allow: []Match{{Kind: MatchLAN}}},
	}, Hosts: []Host{{ID: "h"}}}
	c.Normalize()
	if g := c.Group(GroupAll); g == nil || g.Name != "Internet (All)" || len(g.Entries) != 2 {
		t.Errorf("built-in 'all' not restored: %+v", g)
	}
	if g := c.Group(GroupHome); g == nil || g.Entries[0].Kind != MatchLAN || g.Entries[0].Action != ActionAllow {
		t.Error("built-in 'home' missing")
	}
	if g := c.Group("x"); g == nil || g.BuiltIn {
		t.Error("a user group cannot claim built-in status")
	}
	if c.Hosts[0].Group != GroupHome {
		t.Error("new hosts default to Home network only")
	}
	if c.Settings.RetentionDays != DefaultRetentionDays {
		t.Error("retention default")
	}
}

func TestLoadSaveRoundTrip(t *testing.T) {
	dir := t.TempDir()
	c := sampleConfig()
	if err := Save(dir, c); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(Path(dir))
	if fi.Mode().Perm() != 0600 {
		t.Errorf("config mode %v, want 0600 (password hashes)", fi.Mode().Perm())
	}
	got, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Hosts) != len(c.Hosts) || got.Users[0].Hash != testHash {
		t.Error("round trip lost data")
	}
	empty, err := Load(t.TempDir())
	if err != nil || len(empty.Groups) != 2 {
		t.Errorf("missing file must load as empty config with built-ins: %v %+v", err, empty)
	}
}

func mapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func TestTestGroup(t *testing.T) {
	// The user's example: one address open, Canada signs in, the rest refused.
	g := AccessGroup{ID: "family", Name: "Family", Entries: []Entry{
		{Match: Match{Kind: MatchSubnet, Value: "24.48.0.0/16", Label: "bad block"}, Action: ActionDeny},
		{Match: Match{Kind: MatchIP, Value: "203.0.113.7", Label: "Mom"}, Action: ActionAllow},
		{Match: Match{Kind: MatchLAN}, Action: ActionAllow},
		{Match: Match{Kind: MatchCountry, Value: "CA"}, Action: ActionAuth},
		{Match: Match{Kind: MatchCountry, Value: "US"}, Action: ActionDeny},
	}}
	env := GroupEnv{
		LAN: []netip.Prefix{netip.MustParsePrefix("192.168.2.0/24")},
		CountryOf: func(a netip.Addr) string {
			switch {
			case netip.MustParsePrefix("24.48.0.0/14").Contains(a):
				return "CA"
			case netip.MustParsePrefix("203.0.113.0/24").Contains(a):
				return "CA"
			case netip.MustParsePrefix("8.8.8.0/24").Contains(a):
				return "US"
			}
			return "FR"
		},
	}
	cases := []struct {
		ip      string
		action  string
		allowed bool
		reason  string
	}{
		{"192.168.2.50", ActionAllow, true, "entry 3"},
		{"203.0.113.7", ActionAllow, true, "Mom"},       // Canadian, but entry 2 comes first: no login
		{"203.0.113.8", ActionAuth, true, "country CA"}, // Canadian: sign in
		{"24.48.3.3", ActionDeny, false, "bad block"},   // Canadian, but entry 1 refuses first
		{"8.8.8.8", ActionDeny, false, "country US"},
		{"9.9.9.9", "", false, "no entry"}, // France: nothing matches → refused
		{"::ffff:203.0.113.7", ActionAllow, true, "Mom"},
	}
	for _, c := range cases {
		r := TestGroup(g, netip.MustParseAddr(c.ip), env)
		if r.Action != c.action || r.Allowed != c.allowed || !strings.Contains(r.Reason, c.reason) {
			t.Errorf("%s: %+v, want action=%q reason~%q", c.ip, r, c.action, c.reason)
		}
	}
}

func TestNormalizeConvertsOldGroupsAndLogin(t *testing.T) {
	c := &Config{
		Groups: []AccessGroup{{ID: "fam", Name: "Family",
			Allow: []Match{{Kind: MatchLAN}, {Kind: MatchCountry, Value: "CA"}},
			Deny:  []Match{{Kind: MatchIP, Value: "203.0.113.9"}}}},
		Hosts: []Host{
			{ID: "a", Group: "fam", RequireLogin: true},
			{ID: "b", Group: "all", RequireLogin: true},
			{ID: "c", Group: "fam"},
			{ID: "d", Group: "fam", RequireLogin: true}, // shares "fam-login" with a
		},
	}
	c.Normalize()
	fam := c.Group("fam")
	want := []string{"deny", "allow", "allow"}
	if len(fam.Entries) != 3 || fam.Allow != nil || fam.Deny != nil {
		t.Fatalf("fam not converted: %+v", fam)
	}
	for i, a := range want {
		if fam.Entries[i].Action != a {
			t.Errorf("fam entry %d = %s, want %s (deny first: deny used to win)", i, fam.Entries[i].Action, a)
		}
	}
	if c.Hosts[0].Group != "fam-login" || c.Hosts[3].Group != "fam-login" || c.Hosts[1].Group != "all-login" || c.Hosts[2].Group != "fam" {
		t.Errorf("hosts: %+v", c.Hosts)
	}
	for _, h := range c.Hosts {
		if h.RequireLogin {
			t.Error("require_login must be cleared")
		}
	}
	fl := c.Group("fam-login")
	if fl == nil || fl.Name != "Family + login" || fl.Entries[0].Action != ActionDeny || fl.Entries[1].Action != ActionAuth || fl.Entries[2].Action != ActionAuth {
		t.Errorf("fam-login: %+v", fl)
	}
	if al := c.Group("all-login"); al == nil || al.Name != "Internet (All) + login" || !al.HasAuth() || al.BuiltIn {
		t.Errorf("all-login: %+v", al)
	}
	if !c.HostNeedsLogin(c.Hosts[0]) || c.HostNeedsLogin(c.Hosts[2]) {
		t.Error("HostNeedsLogin")
	}
	var ve ValidationErrors
	if errors.As(Validate(c), &ve) {
		for _, e := range ve {
			if strings.HasPrefix(e.Path, "groups") {
				t.Errorf("converted groups must validate: %v", e)
			}
		}
	}
	n := len(c.Groups)
	c.Normalize() // idempotent
	if len(c.Groups) != n {
		t.Error("Normalize must be idempotent")
	}
}

func TestRenderLoginScreen(t *testing.T) {
	c := sampleConfig()
	c.Groups = append(c.Groups, AccessGroup{ID: "fam-page", Name: "Family page", Entries: []Entry{
		{Match: Match{Kind: MatchLAN}, Action: ActionAllow},
		{Match: Match{Kind: MatchCountry, Value: "CA"}, Action: ActionForm},
	}})
	c.Hosts[0].Group = "fam-page"
	env := sampleEnv()
	env.AuthPortal = netip.MustParseAddrPort("10.43.222.1:8443")
	env.AuthKey = strings.Repeat("ab", 32)
	r, err := Render(c, env)
	if err != nil {
		t.Fatal(err)
	}
	ph := r.Files["servers/photos.conf"]
	for _, want := range []string{
		"location ^~ /__auth/ {", "proxy_pass https://10.43.222.1:8443/wpauth/;", "proxy_set_header X-Wpauth-Key " + env.AuthKey + ";",
		"proxy_set_header X-Wpauth-Host photos;", "proxy_set_header X-Wpauth-Need $znas_g_fam_page;", "proxy_set_header Host $http_host;",
		"location = /__auth_check {\n        internal;", "proxy_pass https://10.43.222.1:8443/wpauth/check;",
		"auth_request /__auth_check;", "auth_request_set $znas_fuser $upstream_http_x_wpauth_user;", "error_page 401 = @znas_login;",
		"return 302 /__auth/login?rd=$request_uri;", `set $znas_fuser "";`, "absolute_redirect off;",
	} {
		if !strings.Contains(ph, want) {
			t.Errorf("photos lacks %q", want)
		}
	}
	// The login page replaces Basic Auth: no prompt, no htpasswd.
	if strings.Contains(ph, "auth_basic") || r.Files["auth/photos.htpasswd"] != "" {
		t.Error("a Login Screen group must not render Basic Auth")
	}
	// Ban/deny checks still come before the login (server-level ifs).
	if strings.Index(ph, "$znas_banned") > strings.Index(ph, "auth_request") {
		t.Error("bans must be checked before the login")
	}
	if !strings.Contains(r.Files["http.conf"], `"~^01" form;`) {
		t.Error("map must carry the form action")
	}
	// The key never reaches another address.
	if strings.Contains(r.Files["servers/nas.conf"], env.AuthKey) {
		t.Error("key leaked into an address without a login page")
	}
	// Portal unknown: those visitors get 503, never the app.
	env.AuthPortal = netip.AddrPort{}
	r2, _ := Render(c, env)
	if !strings.Contains(r2.Files["servers/photos.conf"], "login_unavailable") || !strings.Contains(strings.Join(r2.Warnings, "|"), "login page is not reachable") {
		t.Error("missing portal must fail closed with a warning")
	}
	// A bad key is never printed.
	env.AuthPortal, env.AuthKey = netip.MustParseAddrPort("10.43.222.1:8443"), "x;}"
	r3, _ := Render(c, env)
	if strings.Contains(r3.Files["servers/photos.conf"], "x;}") {
		t.Error("an invalid key reached nginx")
	}
}

func TestValidateBasicAndFormNotMixed(t *testing.T) {
	c := sampleConfig()
	c.Groups = append(c.Groups, AccessGroup{ID: "mix", Name: "Mix", Entries: []Entry{
		{Match: Match{Kind: MatchLAN}, Action: ActionAuth},
		{Match: Match{Kind: MatchCountry, Value: "CA"}, Action: ActionForm},
	}})
	var ve ValidationErrors
	if !errors.As(Validate(c), &ve) || !strings.Contains(ve.Error(), "either Basic Auth or Login Screen") {
		t.Errorf("mixing must be refused: %v", ve)
	}
}
