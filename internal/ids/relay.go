package ids

import "net/netip"

// CategoryDecode is Suricata's class for its own protocol-anomaly events
// (malformed HTTP headers, odd TCP stream state, bad checksums…).
const CategoryDecode = "Generic Protocol Command Decode"

// IsProxyRelayDecode: is this a protocol-decode alert on the web proxy's own
// hop to one of its backends? src is the side that started the connection (see
// ParseEVE), so only connections FROM the proxy count: a device on the LAN
// that sends junk TO the proxy raised its one and only alert there. The proxy forwards whatever junk the Internet
// sends it, so every malformed request already raised its alert on the way
// in; the relayed copy (proxy → private backend) only repeats it. Real attack
// signatures stay: they belong to other categories.
func IsProxyRelayDecode(category, src, dst string, proxy netip.Addr) bool {
	if category != CategoryDecode || !proxy.IsValid() {
		return false
	}
	s, err1 := netip.ParseAddr(src)
	d, err2 := netip.ParseAddr(dst)
	if err1 != nil || err2 != nil {
		return false
	}
	return s == proxy && d.IsPrivate()
}
