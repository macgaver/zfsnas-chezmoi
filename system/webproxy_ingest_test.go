package system

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zfsnas/internal/webaccess"
	"zfsnas/internal/webproxy"
)

func rawLine(sec int64, ip, host string, status int, ua string) string {
	return fmt.Sprintf(`{"t":"%d.250","h":"%s","sn":"%s.example.com","ip":"%s","peer":"%s","m":"GET","u":"/","s":"%d","in":"50","out":"1000","rt":"0.010","urt":"0.009","us":"%d","tls":"TLSv1.3","ua":"%s","ref":"","user":"","d":"allowed"}`,
		sec, host, host, ip, ip, status, status, ua)
}

func TestWebProxyIngest(t *testing.T) {
	stats := t.TempDir()
	conf := t.TempDir()
	g := &wpIngester{configDir: conf, subs: map[chan webaccess.Event]bool{}}
	c := &webproxy.Config{Settings: webproxy.Settings{StatsDir: stats, RetentionDays: 90},
		Hosts: []webproxy.Host{{ID: "photos", Group: webproxy.GroupAll}}}
	p := wpPaths(stats)
	if err := os.MkdirAll(p.Raw, 0755); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).Unix()
	f, _ := os.Create(filepath.Join(p.Raw, "access.log"))
	for i := 0; i < 5; i++ {
		fmt.Fprintln(f, rawLine(base+int64(i), "203.0.113.7", "photos", 200, "Immich_iOS_1.2"))
	}
	fmt.Fprintln(f, "not json")
	f.WriteString(rawLine(base+9, "198.51.100.1", "photos", 200, "curl/8")) // no newline yet: half written
	f.Close()

	now := time.Unix(base+30, 0)
	g.tick(c, now)
	if g.day == nil || g.day.Hours["*"]["10"].Req != 5 {
		t.Fatalf("5 complete lines must be counted, got %+v", g.day)
	}
	if g.st.Skipped != 1 {
		t.Errorf("malformed lines counted: %d", g.st.Skipped)
	}
	// Finish the half line, add more, tick again: no double counting.
	f, _ = os.OpenFile(filepath.Join(p.Raw, "access.log"), os.O_APPEND|os.O_WRONLY, 0644)
	fmt.Fprintln(f)
	fmt.Fprintln(f, rawLine(base+10, "198.51.100.1", "photos", 404, "curl/8"))
	f.Close()
	g.tick(c, now.Add(20*time.Second))
	if got := g.day.Hours["*"]["10"].Req; got != 7 {
		t.Fatalf("after second tick: %d requests, want 7", got)
	}
	g.flushAll(now)

	// Enriched log: gzip members, one JSON event per line.
	zf, err := os.Open(filepath.Join(p.Logs, "2026-12-01.jsonl.gz"))
	if err != nil {
		t.Fatal(err)
	}
	zr, _ := gzip.NewReader(zf)
	sc := bufio.NewScanner(zr)
	n, sawApp := 0, false
	for sc.Scan() {
		var e webaccess.Event
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			t.Fatalf("bad log line %q", sc.Text())
		}
		if e.Software == "Immich app" {
			sawApp = true
		}
		n++
	}
	if n != 7 || !sawApp {
		t.Errorf("log lines %d (immich seen: %v)", n, sawApp)
	}
	// Rollup on disk; a restarted ingester continues from it and from the offset.
	g2 := &wpIngester{configDir: conf, subs: map[chan webaccess.Event]bool{}}
	g2.tick(c, now.Add(time.Minute))
	f, _ = os.OpenFile(filepath.Join(p.Raw, "access.log"), os.O_APPEND|os.O_WRONLY, 0644)
	fmt.Fprintln(f, rawLine(base+40, "203.0.113.7", "photos", 200, "Immich_iOS_1.2"))
	f.Close()
	g2.tick(c, now.Add(2*time.Minute))
	if got := g2.day.Hours["*"]["10"].Req; got != 8 {
		t.Fatalf("after restart: %d requests, want 8 (no re-read, no loss)", got)
	}
	// Visits survive the restart: both visitors are still there, and the
	// returning one continues its visit (6 + 1 requests).
	open := g2.visits.Open()
	if len(open) != 2 {
		t.Errorf("open visits after restart: %d, want 2", len(open))
	}
	for _, v := range open {
		if v.IP == "203.0.113.7" && v.Req != 6 {
			t.Errorf("continued visit has %d requests, want 6", v.Req)
		}
	}
	// Live buffer.
	recent := g.live
	if len(recent) != 7 {
		t.Errorf("live buffer %d", len(recent))
	}
}

func TestWebProxyBansFile(t *testing.T) {
	conf := t.TempDir()
	m := map[string]webaccess.Ban{"203.0.113.9": {IP: "203.0.113.9", Until: time.Now().Add(time.Hour), Count: 1},
		"203.0.113.10": {IP: "203.0.113.10", Until: time.Now().Add(-time.Hour), Count: 2},
		"203.0.113.11": {IP: "203.0.113.11", Until: time.Now().Add(-40 * 24 * time.Hour), Count: 1}}
	_ = webproxy.Save(conf, &webproxy.Config{Enabled: true, Settings: webproxy.Settings{RetentionDays: 90}})
	saveWebProxyBans(conf, m)
	got := LoadWebProxyBans(conf)
	if _, ok := got["203.0.113.11"]; ok {
		t.Error("bans ended over 30 days ago are forgotten")
	}
	if got["203.0.113.10"].Count != 2 {
		t.Error("recent past bans are kept for the doubling")
	}
	old := wpIng.configDir
	wpIng.configDir = conf
	defer func() { wpIng.configDir = old }()
	act := WebProxyActiveBans()
	if len(act) != 1 || act[0].String() != "203.0.113.9/32" {
		t.Errorf("active bans %v", act)
	}
	// Feature disabled: nothing is blocked anywhere.
	_ = webproxy.Save(conf, &webproxy.Config{Enabled: false, Settings: webproxy.Settings{RetentionDays: 90}})
	if act := WebProxyActiveBans(); len(act) != 0 {
		t.Errorf("disabled feature still blocks: %v", act)
	}
}

func TestReportSeriesFilled(t *testing.T) {
	conf := t.TempDir()
	stats := t.TempDir()
	if err := webproxy.Save(conf, &webproxy.Config{Settings: webproxy.Settings{StatsDir: stats, RetentionDays: 90}}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 12, 30, 0, 0, time.UTC)
	d := webaccess.NewDayRollup("2026-12-01")
	e := &webaccess.Event{Time: now.Add(-2 * time.Hour), IP: "203.0.113.5", Host: "photos", Status: 200, Out: 10}
	d.Add(e)
	b, _ := json.Marshal(d)
	os.MkdirAll(wpPaths(stats).Rollup, 0755)
	os.WriteFile(filepath.Join(wpPaths(stats).Rollup, "2026-12-01.json"), b, 0644)
	s := WebProxyReportSummary(conf, "24h", "", now)
	if len(s.Series) != 25 { // 24 h back from 12:30, hourly, both ends included
		t.Fatalf("hourly buckets %d", len(s.Series))
	}
	var hit int64
	for _, p := range s.Series {
		hit += p.Req
	}
	if hit != 1 || s.Req != 1 || s.Visitors != 1 {
		t.Errorf("totals req=%d series=%d visitors=%d", s.Req, hit, s.Visitors)
	}
	s7 := WebProxyReportSummary(conf, "7d", "photos", now)
	if len(s7.Series) != 8 || s7.Req != 1 {
		t.Errorf("daily buckets %d req %d", len(s7.Series), s7.Req)
	}
}

func TestWebProxyAccessAlerts(t *testing.T) {
	var mu sync.Mutex
	var got []string
	old := WebProxyAlert
	WebProxyAlert = func(key, subject, event, details string) { mu.Lock(); got = append(got, event); mu.Unlock() }
	defer func() { WebProxyAlert = old }()
	g := &wpIngester{statsDir: t.TempDir(), subs: map[chan webaccess.Event]bool{}}
	c := &webproxy.Config{Hosts: []webproxy.Host{{ID: "photos", FQDN: "photos.example.com", Group: webproxy.GroupAll},
		{ID: "nas", FQDN: "nas.example.com", Group: webproxy.GroupHome}}}
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	mk := func(d time.Duration, host, cc string, status int) *webaccess.Event {
		return &webaccess.Event{Time: t0.Add(d), Host: host, IP: "203.0.113.5", CC: cc, Country: cc, City: "X", Status: status, Decision: "allowed"}
	}
	g.observeAccess(mk(0, "photos", "CA", 200), c)
	g.observeAccess(mk(time.Hour, "photos", "FR", 200), c) // learning period: silent
	g.observeAccess(mk(30*time.Hour, "photos", "DE", 200), c)
	g.observeAccess(mk(31*time.Hour, "photos", "DE", 200), c) // known now
	g.observeAccess(mk(30*time.Hour, "nas", "JP", 200), c)    // home-only address: never
	// Down: errors over more than 5 minutes, then recovery.
	for i := 0; i < 4; i++ {
		g.observeAccess(mk(40*time.Hour+time.Duration(i)*2*time.Minute, "photos", "CA", 502), c)
	}
	g.observeAccess(mk(41*time.Hour, "photos", "CA", 200), c)
	time.Sleep(50 * time.Millisecond) // alerts are sent from goroutines
	mu.Lock()
	defer mu.Unlock()
	want := map[string]int{"Access from a new country": 1, "Web address target down": 1, "Web address target recovered": 1}
	count := map[string]int{}
	for _, e := range got {
		count[e]++
	}
	for k, n := range want {
		if count[k] != n {
			t.Errorf("%q sent %d times, want %d (all: %v)", k, count[k], n, got)
		}
	}
	if len(got) != 3 {
		t.Errorf("unexpected alerts: %v", got)
	}
}

func TestWebProxyDigest(t *testing.T) {
	mon := time.Date(2026, 12, 7, 8, 0, 0, 0, time.Local) // a Monday
	if !wpDigestDue(time.Time{}, mon) || wpDigestDue(mon.Add(-24*time.Hour), mon) || wpDigestDue(time.Time{}, mon.Add(24*time.Hour)) || wpDigestDue(time.Time{}, mon.Add(-2*time.Hour)) {
		t.Error("digest: Monday 7–13 h, once a week")
	}
	conf, stats := t.TempDir(), t.TempDir()
	_ = webproxy.Save(conf, &webproxy.Config{Settings: webproxy.Settings{StatsDir: stats, RetentionDays: 90}})
	d := webaccess.NewDayRollup(webaccess.DayOf(mon.Add(-time.Hour)))
	d.Add(&webaccess.Event{Time: mon.Add(-time.Hour), IP: "203.0.113.5", Host: "photos", Status: 200, CC: "CA", City: "Laval", Device: "iPhone", Software: "Safari", Kind: "browser"})
	b, _ := json.Marshal(d)
	os.MkdirAll(wpPaths(stats).Rollup, 0755)
	os.WriteFile(filepath.Join(wpPaths(stats).Rollup, d.Date+".json"), b, 0644)
	txt, err := WebProxyDigestHTML(conf, mon)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Weekly report", "Laval, CA", "iPhone · Safari", "Top places"} {
		if !strings.Contains(txt, want) {
			t.Errorf("digest lacks %q:\n%s", want, txt)
		}
	}
}

// A crash between saves must neither lose summarized traffic nor count it
// twice: the read position and the summaries are saved together.
func TestWebProxyIngestCrashConsistency(t *testing.T) {
	stats, conf := t.TempDir(), t.TempDir()
	c := &webproxy.Config{Settings: webproxy.Settings{StatsDir: stats, RetentionDays: 90}, Hosts: []webproxy.Host{{ID: "photos", Group: webproxy.GroupHome}}}
	p := wpPaths(stats)
	os.MkdirAll(p.Raw, 0755)
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).Unix()
	app := func(from, n int) {
		f, _ := os.OpenFile(filepath.Join(p.Raw, "access.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
		for i := from; i < from+n; i++ {
			fmt.Fprintln(f, rawLine(base+int64(i), "203.0.113.7", "photos", 200, "x"))
		}
		f.Close()
	}
	app(0, 5)
	g := &wpIngester{configDir: conf, subs: map[chan webaccess.Event]bool{}}
	now := time.Unix(base+30, 0)
	g.tick(c, now) // first tick saves
	app(5, 3)
	g.tick(c, now.Add(20*time.Second)) // processed in memory only, then "crash"
	g2 := &wpIngester{configDir: conf, subs: map[chan webaccess.Event]bool{}}
	g2.tick(c, now.Add(40*time.Second))
	if got := g2.day.Hours["*"]["10"].Req; got != 8 {
		t.Fatalf("after a crash: %d requests summarized, want exactly 8", got)
	}
}

func TestWebProxyMoveStats(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	p := wpPaths(from)
	os.MkdirAll(p.Rollup, 0755)
	os.WriteFile(filepath.Join(p.Rollup, "2026-12-01.json"), []byte(`{"date":"2026-12-01"}`), 0644)
	os.MkdirAll(filepath.Join(from, "geo"), 0755)
	os.WriteFile(filepath.Join(from, "geo", "dbip-city-lite.mmdb"), []byte("x"), 0644)
	if err := WebProxyMoveStats(from, to); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(wpPaths(to).Rollup, "2026-12-01.json")); err != nil {
		t.Error("summaries must move to the new folder")
	}
	if _, err := os.Stat(p.Root); err == nil {
		t.Error("the old copy must be gone")
	}
	if _, err := os.Stat(filepath.Join(from, "geo", "dbip-city-lite.mmdb")); err != nil {
		t.Error("shared location databases stay where they are")
	}
	if err := WebProxyMoveStats(to, to); err != nil {
		t.Error("same folder: no-op")
	}
}

func TestWebProxyTargetDownWait(t *testing.T) {
	var mu sync.Mutex
	var got []string
	old, oldAfter := WebProxyAlert, WebProxyDownAfter
	WebProxyAlert = func(key, subject, event, details string) { mu.Lock(); got = append(got, event); mu.Unlock() }
	WebProxyDownAfter = func() time.Duration { return 15 * time.Minute }
	defer func() { WebProxyAlert, WebProxyDownAfter = old, oldAfter }()
	count := func() int { time.Sleep(30 * time.Millisecond); mu.Lock(); defer mu.Unlock(); return len(got) }

	g := &wpIngester{statsDir: t.TempDir(), subs: map[chan webaccess.Event]bool{}}
	c := &webproxy.Config{Hosts: []webproxy.Host{{ID: "photos", FQDN: "photos.example.com", Group: webproxy.GroupAll, Enabled: true}}}
	var alive atomic.Bool
	oldAsk := wpTargetAnswers
	wpTargetAnswers = func(webproxy.Host) bool { return alive.Load() }
	defer func() { wpTargetAnswers = oldAsk }()
	locked := func(g *wpIngester, f func()) { g.mu.Lock(); defer g.mu.Unlock(); f() }
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 4; i++ { // 4 failures over 6 minutes, then silence
		locked(g, func() {
			g.observeAccess(&webaccess.Event{Time: t0.Add(time.Duration(i) * 2 * time.Minute), Host: "photos", Status: 502, Decision: "allowed"}, c)
		})
	}
	if n := count(); n != 0 {
		t.Fatalf("alert before the 15 min wait: %v", got)
	}
	locked(g, func() { g.checkDownAll(c, t0.Add(10*time.Minute)) })
	if n := count(); n != 0 {
		t.Fatalf("alert at 10 min: %v", got)
	}
	// The wait is over and no request arrives, but the app answers us: a quick
	// restart, nothing to report.
	alive.Store(true)
	locked(g, func() { g.checkDownAll(c, t0.Add(15*time.Minute)) })
	if n := count(); n != 0 {
		t.Fatalf("alert for an app that answers: %v", got)
	}
	// Still silent and now it does not answer: reported, once.
	alive.Store(false)
	locked(g, func() { g.checkDownAll(c, t0.Add(16*time.Minute)) })
	count()
	locked(g, func() { g.checkDownAll(c, t0.Add(18*time.Minute)) })
	if n := count(); n != 1 || got[0] != "Web address target down" {
		t.Fatalf("want one down alert at 15 min, got %v", got)
	}

	// Fewer than 3 failures never alerts, however long.
	g2 := &wpIngester{statsDir: t.TempDir(), subs: map[chan webaccess.Event]bool{}}
	locked(g2, func() {
		g2.observeAccess(&webaccess.Event{Time: t0, Host: "photos", Status: 504, Decision: "allowed"}, c)
	})
	locked(g2, func() { g2.checkDownAll(c, t0.Add(time.Hour)) })
	if n := count(); n != 1 {
		t.Fatalf("single failure alerted: %v", got)
	}
}

// A restart that caused errors, silence, then one more error much later is a
// new incident; an address switched off is not reported at all.
func TestWebProxyTargetDownStaleStreak(t *testing.T) {
	var n atomic.Int32
	old, oldAfter, oldAsk := WebProxyAlert, WebProxyDownAfter, wpTargetAnswers
	WebProxyAlert = func(key, subject, event, details string) { n.Add(1) }
	WebProxyDownAfter = func() time.Duration { return 5 * time.Minute }
	var alive atomic.Bool
	alive.Store(true)
	wpTargetAnswers = func(webproxy.Host) bool { return alive.Load() }
	defer func() { WebProxyAlert, WebProxyDownAfter, wpTargetAnswers = old, oldAfter, oldAsk }()
	wait := func() int32 { time.Sleep(30 * time.Millisecond); return n.Load() }
	host := webproxy.Host{ID: "p", FQDN: "p.example.com", Group: webproxy.GroupAll, Enabled: true}
	c := &webproxy.Config{Hosts: []webproxy.Host{host}}
	g := &wpIngester{statsDir: t.TempDir(), subs: map[chan webaccess.Event]bool{}}
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	fail := func(at time.Duration) {
		g.mu.Lock()
		g.observeAccess(&webaccess.Event{Time: t0.Add(at), Host: "p", Status: 502, Decision: "allowed"}, c)
		g.mu.Unlock()
	}
	tick := func(at time.Duration) { g.mu.Lock(); g.checkDownAll(c, t0.Add(at)); g.mu.Unlock() }
	for i := 0; i < 3; i++ {
		fail(time.Duration(i) * time.Second)
	}
	tick(5 * time.Minute)
	if wait() != 0 {
		t.Fatal("alert after a quick restart")
	}
	fail(10 * time.Hour)
	if wait() != 0 {
		t.Fatal("one error hours later must start a new streak")
	}
	// A target that accepts connections but keeps failing requests is still
	// reported by the requests themselves.
	for i := 1; i <= 3; i++ {
		fail(10*time.Hour + time.Duration(i)*2*time.Minute)
		tick(10*time.Hour + time.Duration(i)*2*time.Minute)
	}
	if got := wait(); got != 1 {
		t.Fatalf("want 1 alert, got %d", got)
	}
	// Switched off during the streak.
	alive.Store(false)
	g.aw.forgetFailures("p")
	for i := 0; i < 3; i++ {
		fail(20*time.Hour + time.Duration(i)*time.Second)
	}
	c.Hosts[0].Enabled = false
	tick(21 * time.Hour)
	if got := wait(); got != 1 {
		t.Fatalf("a disabled address was reported (%d)", got)
	}
}

func TestWpHTTPAnswers(t *testing.T) {
	code := http.StatusUnauthorized
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }))
	addr := srv.Listener.Addr().String()
	if !wpHTTPAnswers("https", addr, "p.example.com") {
		t.Fatal("a login page is an answer")
	}
	code = http.StatusBadGateway
	if wpHTTPAnswers("https", addr, "p.example.com") {
		t.Fatal("a gateway error is not")
	}
	srv.Close()
	if wpHTTPAnswers("https", addr, "p.example.com") {
		t.Fatal("nothing listens")
	}
}
