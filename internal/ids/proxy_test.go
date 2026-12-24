package ids

import (
	"net/netip"
	"testing"
)

func TestFromProxy(t *testing.T) {
	proxy := netip.MustParseAddr("10.0.3.10")
	raw := func(src, http string) []byte {
		return []byte(`{"event_type":"alert","src_ip":"` + src + `","dest_ip":"10.0.7.4","dest_port":80,"proto":"TCP","alert":{"signature_id":1,"severity":1}` + http + `}`)
	}
	for _, c := range []struct{ name, src, http, wantSrc, wantVia string }{
		{"visitor known", "10.0.3.10", `,"http":{"xff":"203.0.113.9"}`, "203.0.113.9", "10.0.3.10"},
		{"visitor missing", "10.0.3.10", ``, "10.0.3.10", "10.0.3.10"},
		{"junk header", "10.0.3.10", `,"http":{"xff":"<b>"}`, "10.0.3.10", "10.0.3.10"},
		{"forged by someone else", "198.51.100.7", `,"http":{"xff":"203.0.113.9"}`, "198.51.100.7", ""},
	} {
		e, ok := ParseEVE(raw(c.src, c.http))
		if !ok {
			t.Fatal(c.name)
		}
		e.FromProxy(proxy)
		if e.Src != c.wantSrc || e.Via != c.wantVia {
			t.Errorf("%s: src %s via %q", c.name, e.Src, e.Via)
		}
	}
	e, _ := ParseEVE(raw("10.0.3.10", `,"http":{"xff":"203.0.113.9"}`))
	if e.FromProxy(netip.Addr{}); e.Via != "" {
		t.Error("no known proxy: untouched")
	}
}
