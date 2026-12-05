package webaccess

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// A real line written by the generated log_format (from the nested-VM test).
const sampleLine = `{"t":"1796087251.667","h":"hello","sn":"hello.znas-test.duckdns.org","ip":"203.0.113.7","peer":"203.0.113.7","m":"GET","u":"/","s":"200","in":"40","out":"156","rt":"0.004","urt":"0.004","us":"200","tls":"TLSv1.3","ua":"Immich_iOS_1.123.0","ref":"","user":"anna","d":"allowed"}`

func TestParseLine(t *testing.T) {
	e, err := ParseLine([]byte(sampleLine))
	if err != nil {
		t.Fatal(err)
	}
	if e.Host != "hello" || e.IP != "203.0.113.7" || e.Status != 200 || e.Out != 156 || e.User != "anna" || e.Decision != "allowed" {
		t.Errorf("parsed %+v", e)
	}
	if e.Time.Unix() != 1796087251 || e.Time.Nanosecond()/1e6 != 667 {
		t.Errorf("time %v", e.Time)
	}
	for _, bad := range []string{"", "{", `{"t":"x","ip":"1.2.3.4"}`, `{"t":"1","ip":"not-an-ip"}`} {
		if _, err := ParseLine([]byte(bad)); err == nil {
			t.Errorf("must reject %q", bad)
		}
	}
	long := fmt.Sprintf(`{"t":"1","ip":"1.2.3.4","ua":"%s"}`, string(make([]byte, 70000)))
	if _, err := ParseLine([]byte(long)); err == nil {
		t.Error("oversized lines must be refused")
	}
}

func TestEnrich(t *testing.T) {
	en := &Enricher{
		Geo: func(a netip.Addr) GeoInfo {
			return GeoInfo{CC: "CA", Country: "Canada", City: "Montréal", ASN: 577, Org: "Bell Canada"}
		},
		Lists:  func(a netip.Addr) []string { return nil },
		Labels: func(a netip.Addr) string { return "Anna's phone" },
		Local:  func(a netip.Addr) bool { return netip.MustParsePrefix("192.168.0.0/16").Contains(a) },
	}
	e, _ := ParseLine([]byte(sampleLine))
	en.Enrich(&e)
	if e.City != "Montréal" || e.Net != NetISP || e.Client().Label() != "Apple device · Immich app" || e.Label != "Anna's phone" || e.Local {
		t.Errorf("enriched %+v", e)
	}
	e2 := e
	e2.IP = "192.168.2.20"
	e2.CC, e2.City, e2.Net = "", "", ""
	en.Enrich(&e2)
	if !e2.Local || e2.CC != "" || e2.Net != "" {
		t.Errorf("home visitors are not geolocated: %+v", e2)
	}
}

func ev(sec int64, ip, host string, status int, user string) *Event {
	return &Event{Time: time.Unix(1796083200+sec, 0).UTC(), IP: ip, Host: host, Status: status, User: user, Out: 100, UA: "UA-" + ip, CC: "CA", City: "Laval", ASN: 812, Org: "Rogers", Path: "/p", Decision: "allowed"}
}

func TestRollup(t *testing.T) {
	d := NewDayRollup("2026-12-01")
	d.Add(ev(0, "1.1.1.1", "photos", 200, "anna"))
	d.Add(ev(60, "1.1.1.1", "photos", 200, "anna"))
	d.Add(ev(120, "2.2.2.2", "photos", 404, ""))
	blk := ev(180, "3.3.3.3", "files", 403, "")
	blk.Decision = "group"
	d.Add(blk)
	all := d.Hours["*"]["0"]
	if all.Req != 4 || all.S2 != 2 || all.S4 != 2 || all.Blocked != 1 || all.IPs != 3 || all.Out != 400 {
		t.Errorf("hour totals %+v", all)
	}
	if p := d.Hours["photos"]["0"]; p.Req != 3 || p.IPs != 2 {
		t.Errorf("per host %+v", p)
	}
	if c := d.Dims["photos"]["user"]["anna"]; c == nil || c.Req != 2 {
		t.Errorf("user dim %+v", d.Dims["photos"]["user"])
	}
	if c := d.Dims["*"]["asn"]["AS812 Rogers"]; c == nil || c.Req != 4 {
		t.Errorf("asn dim %+v", d.Dims["*"]["asn"])
	}
	if c := d.Dims["*"]["decision"]["group"]; c == nil || c.Blocked != 1 {
		t.Errorf("decision dim %+v", d.Dims["*"]["decision"])
	}
	// Merge doubles counts, keeps max distinct.
	o := NewDayRollup("2026-12-01")
	o.Merge(d)
	o.Merge(d)
	if o.Hours["*"]["0"].Req != 8 || o.Hours["*"]["0"].IPs != 3 {
		t.Errorf("merge %+v", o.Hours["*"]["0"])
	}
}

func TestRollupTrim(t *testing.T) {
	d := NewDayRollup("2026-12-01")
	for i := 0; i < 1500; i++ {
		e := ev(int64(i), fmt.Sprintf("10.%d.%d.%d", i/65536, (i/256)%256, i%256), "h", 200, "")
		e.Local = false
		d.Add(e)
	}
	d.Add(ev(1, "10.0.0.1", "h", 200, "")) // one address with 2 requests
	d.Trim()
	if n := len(d.Dims["*"]["ip"]); n != 1000 {
		t.Errorf("ip dimension trimmed to %d, want 1000", n)
	}
	if _, ok := d.Dims["*"]["ip"]["10.0.0.1"]; !ok {
		t.Error("the top address must survive the trim")
	}
}

func TestVisits(t *testing.T) {
	vs := NewVisits()
	if c := vs.Add(ev(0, "1.1.1.1", "photos", 200, "anna")); c != nil {
		t.Fatal("nothing to close yet")
	}
	vs.Add(ev(60, "1.1.1.1", "files", 200, "anna"))
	vs.Add(ev(90, "1.1.1.1", "photos", 401, "admin")) // a failed try stays in the same visit
	vs.Add(ev(120, "9.9.9.9", "photos", 200, ""))
	open := vs.Open()
	if len(open) != 2 {
		t.Fatalf("open visits %d", len(open))
	}
	var anna Visit
	for _, v := range open {
		if v.IP == "1.1.1.1" {
			anna = v
		}
	}
	if anna.Req != 3 || anna.User != "anna" || len(anna.Hosts) != 2 || anna.Failed != 1 || anna.City != "Laval" {
		t.Errorf("anna's visit %+v", anna)
	}
	// Coming back after the gap closes the first visit.
	if c := vs.Add(ev(60+int64(VisitGap/time.Second)+120, "1.1.1.1", "photos", 200, "anna")); c == nil || c.Req != 3 {
		t.Errorf("gap must close the visit: %+v", c)
	}
	closed := vs.Sweep(time.Unix(1796083200, 0).Add(3 * time.Hour))
	if len(closed) != 2 {
		t.Errorf("sweep closed %d", len(closed))
	}
}

func TestBanWatch(t *testing.T) {
	b := NewBanWatch()
	for i := 0; i < BanFailedLogins-1; i++ {
		if ban, _ := b.Observe(ev(int64(i), "5.5.5.5", "photos", 401, "admin")); ban {
			t.Fatalf("banned too early at %d", i)
		}
	}
	if ban, why := b.Observe(ev(20, "5.5.5.5", "photos", 401, "root")); !ban || why != "repeated failed logins" {
		t.Errorf("10th failure must ban: %v %q", ban, why)
	}
	// Slow guessing (outside the window) never adds up.
	b2 := NewBanWatch()
	for i := 0; i < 30; i++ {
		if ban, _ := b2.Observe(ev(int64(i)*int64(BanWindow/time.Second+1)/2, "6.6.6.6", "photos", 401, "x")); ban && i < 9 {
			t.Fatalf("slow attempts must not ban early (%d)", i)
		}
	}
	// Probing: 50 not-found.
	b3 := NewBanWatch()
	var banned bool
	for i := 0; i < BanErrors; i++ {
		banned, _ = b3.Observe(ev(int64(i), "7.7.7.7", "photos", 404, ""))
	}
	if !banned {
		t.Error("50 not-found answers must ban")
	}
	// Home network: never.
	b4 := NewBanWatch()
	for i := 0; i < 100; i++ {
		e := ev(int64(i), "192.168.2.9", "photos", 401, "x")
		e.Local = true
		if ban, _ := b4.Observe(e); ban {
			t.Fatal("a home address must never be banned")
		}
	}
	// Login prompts (401 without credentials, e.g. Safari's favicon
	// requests) are not failed logins: a signed-in user must never be banned.
	b6 := NewBanWatch()
	for i := 0; i < 200; i++ {
		if ban, _ := b6.Observe(ev(int64(i), "67.69.76.225", "photos", 401, "")); ban {
			t.Fatal("401 without a user name must not count")
		}
	}
	// Successful requests do not count.
	b5 := NewBanWatch()
	for i := 0; i < 200; i++ {
		if ban, _ := b5.Observe(ev(int64(i), "8.8.8.8", "photos", 200, "")); ban {
			t.Fatal("200s must not ban")
		}
	}
}

func TestBanDuration(t *testing.T) {
	for n, want := range map[int]time.Duration{1: time.Hour, 2: 2 * time.Hour, 4: 8 * time.Hour, 8: 128 * time.Hour, 9: BanMax, 50: BanMax} {
		if got := BanDuration(n); got != want {
			t.Errorf("BanDuration(%d) = %v, want %v", n, got, want)
		}
	}
}

func TestVisitFillsLocationLater(t *testing.T) {
	vs := NewVisits()
	first := ev(0, "67.69.76.225", "photos", 200, "anna")
	first.CC, first.City, first.ASN, first.Org = "", "", 0, ""
	vs.Add(first)
	vs.Add(ev(60, "67.69.76.225", "photos", 200, "anna")) // now enriched
	v := vs.Open()[0]
	if v.City != "Laval" || v.ASN != 812 {
		t.Errorf("visit must learn location from later requests: %+v", v)
	}
}

// Rules set in the Web Proxy settings: thresholds, first block, cap,
// no doubling, and "until lifted by hand".
func TestBanRules(t *testing.T) {
	r := BanRules{Logins: 3, Errors: 20, First: 30 * time.Minute, Max: 2 * time.Hour}
	for n, want := range map[int]time.Duration{1: 30 * time.Minute, 2: time.Hour, 3: 2 * time.Hour, 9: 2 * time.Hour} {
		if got := r.Duration(n); got != want {
			t.Errorf("Duration(%d) = %v, want %v", n, got, want)
		}
	}
	r.NoDoubling = true
	if got := r.Duration(5); got != 30*time.Minute {
		t.Errorf("no doubling: %v", got)
	}
	if got := (BanRules{First: BanForever}).Duration(1); got != BanForever {
		t.Errorf("forever: %v", got)
	}
	b := NewBanWatch()
	ev := func(i int64) *Event {
		return &Event{Time: time.Unix(1_700_000_000+i, 0), IP: "203.0.113.5", Host: "photos", Status: 401, User: "admin"}
	}
	for i := int64(0); i < 2; i++ {
		if ban, _ := b.ObserveWith(ev(i), r); ban {
			t.Fatal("banned before the threshold")
		}
	}
	if ban, _ := b.ObserveWith(ev(3), r); !ban {
		t.Fatal("not banned at the 3rd failed login")
	}
}
