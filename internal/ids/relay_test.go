package ids

import (
	"net/netip"
	"testing"
)

func TestIsProxyRelayDecode(t *testing.T) {
	proxy := netip.MustParseAddr("10.0.3.10")
	cases := []struct {
		name          string
		cat, src, dst string
		proxy         netip.Addr
		want          bool
	}{
		{"proxy to backend, decode", CategoryDecode, "10.0.3.10", "10.0.7.4", proxy, true},
		{"LAN device to the proxy, decode, is kept", CategoryDecode, "192.168.1.50", "10.0.3.10", proxy, false},
		{"proxy to the host itself", CategoryDecode, "10.0.3.10", "10.0.3.1", proxy, true},
		{"real attack signature from the proxy is kept", "Web Application Attack", "10.0.3.10", "10.0.7.4", proxy, false},
		{"internet to proxy, decode, is kept", CategoryDecode, "203.0.113.9", "10.0.3.10", proxy, false},
		{"proxy to internet, decode, is kept", CategoryDecode, "10.0.3.10", "198.51.100.7", proxy, false},
		{"not the proxy", CategoryDecode, "10.0.3.11", "10.0.7.4", proxy, false},
		{"no proxy known", CategoryDecode, "10.0.3.10", "10.0.7.4", netip.Addr{}, false},
		{"garbage address", CategoryDecode, "10.0.3.10", "nope", proxy, false},
	}
	for _, c := range cases {
		if got := IsProxyRelayDecode(c.cat, c.src, c.dst, c.proxy); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
