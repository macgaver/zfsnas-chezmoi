package system

// Web addresses in the Firewall's local DNS (Web Proxy settings → Local
// DNS): every web address is published in the DNS server of the networks
// the admin picks, pointing to this server's address on that network, so
// devices at home reach the proxy directly instead of through the public
// address. One hosts file lists each name with every chosen address; the
// DNS server answers each network with the address on its own subnet
// (dnsmasq localise-queries). The portal writes the file into
// /etc/znas-sdn; the DHCP supervisor (root) copies it into the folder the
// DNS server watches.

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"

	"zfsnas/internal/sdn"
	"zfsnas/internal/webproxy"
)

var (
	sdnWebProxyHosts    = "/etc/znas-sdn/webproxy.hosts" // written by the portal
	sdnWebProxyHostsRun = "webproxy.hosts"               // its copy's name in the DNS hosts folder
)

// WebProxyLocalDNSIface is a network where the Firewall's DNS answers.
type WebProxyLocalDNSIface struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Device   string   `json:"device"`
	IPs      []string `json:"ips"` // this server's addresses there
	Selected bool     `json:"selected"`
	IP       string   `json:"ip,omitempty"` // the chosen one
}

// WebProxyLocalDNSView is the settings section's state.
type WebProxyLocalDNSView struct {
	Available  bool                    `json:"available"`
	Reason     string                  `json:"reason,omitempty"` // why not available
	Interfaces []WebProxyLocalDNSIface `json:"interfaces"`
	Names      []string                `json:"names"`               // the names published
	DirectIP   string                  `json:"direct_ip,omitempty"` // the proxy has its own LAN address: names point to it
}

// webProxyIfaceIPs lists this server's IPv4 addresses on a Firewall
// interface: the configured one and virtual IPs first, then live ones
// (DHCP-assigned).
func webProxyIfaceIPs(in sdn.Interface, live func(dev string) []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if i := strings.IndexByte(s, '/'); i > 0 {
			s = s[:i]
		}
		if a, err := netip.ParseAddr(s); err == nil && a.Is4() && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if in.IPv4Mode == "static" {
		add(in.IPv4)
	}
	for _, v := range in.VirtualIPs {
		add(v.Address)
	}
	if live != nil {
		for _, s := range live(in.L3Device()) {
			add(s)
		}
	}
	return out
}

func liveIPv4(dev string) []string {
	ifc, err := net.InterfaceByName(dev)
	if err != nil {
		return nil
	}
	addrs, _ := ifc.Addrs()
	var out []string
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			out = append(out, n.IP.String())
		}
	}
	sort.Strings(out)
	return out
}

// webProxyLocalDNSIfaces: the networks where the Firewall's DNS answers,
// or why there are none.
func webProxyLocalDNSIfaces() ([]WebProxyLocalDNSIface, string) {
	if !SDNEnabledOnDisk() {
		return nil, "Needs the Firewall feature (Requisites → Optional Features)."
	}
	c, err := (sdn.Store{Dir: sdnConfigDir}).LoadConfirmed()
	if err != nil || c == nil {
		return nil, "The Firewall configuration could not be read."
	}
	if !c.DNS.Enabled || len(c.DNS.Interfaces) == 0 {
		return nil, "The Firewall's DNS server is off: turn it on in Firewall → DHCP & DNS."
	}
	var out []WebProxyLocalDNSIface
	for _, id := range c.DNS.Interfaces {
		in := c.InterfaceByID(id)
		if in == nil || in.Disabled {
			continue
		}
		name := in.Name
		if name == "" {
			name = in.L3Device()
		}
		out = append(out, WebProxyLocalDNSIface{ID: in.ID, Name: name, Device: in.L3Device(), IPs: webProxyIfaceIPs(*in, liveIPv4)})
	}
	if len(out) == 0 {
		return nil, "The Firewall's DNS server answers on no active network."
	}
	return out, ""
}

// webProxyLocalNames: every name of the enabled web addresses.
func webProxyLocalNames(c *webproxy.Config) []string {
	var out []string
	seen := map[string]bool{}
	for _, h := range c.Hosts {
		if !h.Enabled {
			continue
		}
		for _, n := range append([]string{h.FQDN}, h.Aliases...) {
			if n != "" && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	sort.Strings(out)
	return out
}

// WebProxyLocalDNS returns the settings section's state.
func WebProxyLocalDNS(configDir string) WebProxyLocalDNSView {
	v := WebProxyLocalDNSView{Interfaces: []WebProxyLocalDNSIface{}, Names: []string{}}
	c, err := webproxy.Load(configDir)
	if err != nil {
		v.Reason = err.Error()
		return v
	}
	if n := webProxyLocalNames(c); n != nil {
		v.Names = n
	}
	ifs, why := webProxyLocalDNSIfaces()
	if why != "" {
		v.Reason = why
		return v
	}
	v.Available = true
	chosen := map[string]string{}
	for _, t := range c.Settings.LocalDNS {
		chosen[t.Interface] = t.IP
	}
	for i := range ifs {
		if ip, ok := chosen[ifs[i].ID]; ok {
			ifs[i].Selected, ifs[i].IP = true, ip
		}
	}
	v.Interfaces = ifs
	if info := webProxyInfo(); info.Running && info.IP != "" && !webProxyOnNATNetwork() {
		v.DirectIP = info.IP
	}
	return v
}

// WebProxyCheckLocalDNS validates a selection against the networks where
// the DNS answers and this server's addresses there.
func WebProxyCheckLocalDNS(sel []webproxy.LocalDNSTarget) error {
	if len(sel) == 0 {
		return nil
	}
	ifs, why := webProxyLocalDNSIfaces()
	if why != "" {
		return fmt.Errorf("%s", why)
	}
	byID := map[string]WebProxyLocalDNSIface{}
	for _, in := range ifs {
		byID[in.ID] = in
	}
	for _, t := range sel {
		in, ok := byID[t.Interface]
		if !ok {
			return fmt.Errorf("the Firewall's DNS does not answer on network %q", t.Interface)
		}
		found := false
		for _, ip := range in.IPs {
			found = found || ip == t.IP
		}
		if !found {
			return fmt.Errorf("%s is not an address of this server on %s", t.IP, in.Name)
		}
	}
	return nil
}

// webProxyLocalDNSText renders the hosts file ("" = none). direct: the
// proxy's own LAN address, used instead of the chosen ones.
func webProxyLocalDNSText(c *webproxy.Config, direct string) string {
	if !c.Enabled || len(c.Settings.LocalDNS) == 0 {
		return ""
	}
	names := webProxyLocalNames(c)
	if len(names) == 0 {
		return ""
	}
	var ips []string
	seen := map[string]bool{}
	for _, t := range c.Settings.LocalDNS {
		ip := t.IP
		if direct != "" {
			ip = direct
		}
		if !seen[ip] {
			seen[ip] = true
			ips = append(ips, ip)
		}
	}
	var b strings.Builder
	b.WriteString("# Web Proxy addresses, managed by ZNAS (Web Proxy settings → Local DNS)\n")
	for _, ip := range ips {
		for i := 0; i < len(names); i += 8 { // a few names per line
			j := min(i+8, len(names))
			fmt.Fprintf(&b, "%s %s\n", ip, strings.Join(names[i:j], " "))
		}
	}
	return b.String()
}

// WebProxySyncLocalDNS writes (or removes) the hosts file for the
// Firewall's DNS. Without the Firewall nothing is written.
func WebProxySyncLocalDNS(configDir string) error {
	if !SDNEnabledOnDisk() {
		return nil
	}
	c, err := webproxy.Load(configDir)
	if err != nil {
		return err
	}
	direct := ""
	if len(c.Settings.LocalDNS) > 0 {
		if info := webProxyInfo(); info.Running && info.IP != "" && !webProxyOnNATNetwork() {
			direct = info.IP
		}
	}
	_, err = sdnSyncFile(sdnWebProxyHosts, webProxyLocalDNSText(c, direct))
	return err
}
