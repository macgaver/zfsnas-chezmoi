package system

// Where visitors reach the proxy (Web Proxy settings → Listening).
//
//   - Addresses of this server (LAN addresses, virtual IPs…): Incus NAT
//     proxy devices, one per address and port. They match the destination
//     address, so traffic merely passing through the server is untouched.
//   - Internet interfaces of the Firewall (WAN, PPPoE): Firewall port
//     forwards bound to the interface, which follow a dynamic address. Only
//     internet interfaces are offered: an interface forward catches every
//     packet arriving there for that port, whatever its destination.
//
// Nothing chosen = automatic: the server's main address, as before.

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"

	"zfsnas/internal/sdn"
	"zfsnas/internal/webproxy"
)

// WebProxyListenAddr is an address of this server the proxy can listen on.
type WebProxyListenAddr struct {
	IP     string `json:"ip"`
	Device string `json:"device"`
	Name   string `json:"name,omitempty"` // the Firewall's name of the network
	Kind   string `json:"kind,omitempty"` // "virtual" for a Firewall virtual IP
}

// WebProxyListenIface is a Firewall internet interface.
type WebProxyListenIface struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Device  string `json:"device"`
	Kind    string `json:"kind"`              // physical, vlan, pppoe…
	Address string `json:"address,omitempty"` // current address
}

// WebProxyListenView is the settings section's state.
type WebProxyListenView struct {
	Addresses  []WebProxyListenAddr  `json:"addresses"`
	Interfaces []WebProxyListenIface `json:"interfaces"` // empty without the Firewall
	Firewall   bool                  `json:"firewall"`
	PrimaryIP  string                `json:"primary_ip"`
	DirectIP   string                `json:"direct_ip,omitempty"` // the proxy has its own LAN address: none of this applies
	IPs        []string              `json:"ips"`
	Ifaces     []string              `json:"ifaces"`
	HTTPSPort  int                   `json:"https_port"`
	HTTPPort   int                   `json:"http_port"`
	NoHTTP     bool                  `json:"no_http"`
	HTTP01     []string              `json:"http01_domains"` // domains that need port 80
	PortalPort int                   `json:"portal_port"`
}

// webProxySkipDevice: devices whose addresses are no place to listen on
// (loopback, container plumbing).
func webProxySkipDevice(name string) bool {
	if name == "lo" {
		return true
	}
	for _, p := range []string{"veth", "docker", "tap"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// webProxyHostAddrs lists this server's IPv4 addresses (not loopback, not
// link-local, not on the proxy container's own network).
func webProxyHostAddrs(proxyIP string) []WebProxyListenAddr {
	ct, _ := netip.ParseAddr(proxyIP)
	ifs, _ := net.Interfaces()
	var out []WebProxyListenAddr
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || webProxySkipDevice(ifc.Name) {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.To4() == nil || n.IP.IsLoopback() || n.IP.IsLinkLocalUnicast() {
				continue
			}
			ip, _ := netip.AddrFromSlice(n.IP.To4())
			ones, _ := n.Mask.Size()
			if ct.IsValid() && netip.PrefixFrom(ip, ones).Masked().Contains(ct) {
				continue // the proxy's own network: listening there reaches nobody
			}
			out = append(out, WebProxyListenAddr{IP: ip.String(), Device: ifc.Name})
		}
	}
	return out
}

// webProxyFirewallConfig: the confirmed Firewall configuration, nil when
// the feature is off.
func webProxyFirewallConfig() *sdn.Config {
	if !SDNEnabledOnDisk() {
		return nil
	}
	c, err := (sdn.Store{Dir: sdnConfigDir}).LoadConfirmed()
	if err != nil {
		return nil
	}
	return c
}

// webProxyInternetIfaces: the Firewall's internet interfaces.
func webProxyInternetIfaces(fw *sdn.Config) []WebProxyListenIface {
	if fw == nil {
		return nil
	}
	gw := map[string]bool{}
	for _, g := range fw.Gateways {
		gw[g.Interface] = true
	}
	var out []WebProxyListenIface
	for _, in := range fw.Interfaces {
		if in.Disabled || !(in.Role == "wan" || gw[in.ID] || in.Kind == "pppoe") {
			continue
		}
		v := WebProxyListenIface{ID: in.ID, Name: in.Name, Device: in.L3Device(), Kind: in.Kind}
		if v.Name == "" {
			v.Name = v.Device
		}
		if ips := liveIPv4(in.L3Device()); len(ips) > 0 {
			v.Address = ips[0]
		}
		out = append(out, v)
	}
	return out
}

// WebProxyListen returns the Listening section's state.
func WebProxyListen(configDir string) WebProxyListenView {
	c, _ := webproxy.Load(configDir)
	if c == nil {
		c = &webproxy.Config{}
	}
	info := webProxyInfo()
	v := WebProxyListenView{IPs: append([]string{}, c.Settings.ListenIPs...), Ifaces: append([]string{}, c.Settings.ListenIfaces...),
		HTTPSPort: c.Settings.ListenHTTPS(), HTTPPort: c.Settings.ListenHTTP(), PortalPort: WebProxyPortalPort,
		NoHTTP: c.Settings.NoHTTP, HTTP01: c.HTTP01Domains(),
		Addresses: []WebProxyListenAddr{}, Interfaces: []WebProxyListenIface{}}
	v.PrimaryIP, _ = hostPrimaryIPv4()
	if info.Running && info.IP != "" && !webProxyOnNATNetwork() {
		v.DirectIP = info.IP
	}
	addrs := webProxyHostAddrs(info.IP)
	fw := webProxyFirewallConfig()
	wan := map[string]bool{}
	if fw != nil {
		v.Firewall = true
		v.Interfaces = webProxyInternetIfaces(fw)
		for _, in := range v.Interfaces {
			wan[in.Device] = true
		}
		names, vips := map[string]string{}, map[string]bool{}
		for _, in := range fw.Interfaces {
			names[in.L3Device()] = in.Name
			for _, x := range in.VirtualIPs {
				vips[x.Address] = true
			}
		}
		for i := range addrs {
			addrs[i].Name = names[addrs[i].Device]
			if vips[addrs[i].IP] {
				addrs[i].Kind = "virtual"
			}
		}
	}
	for _, a := range addrs {
		if !wan[a.Device] { // internet interfaces are offered as interfaces
			v.Addresses = append(v.Addresses, a)
		}
	}
	sort.SliceStable(v.Addresses, func(i, j int) bool { return v.Addresses[i].Device < v.Addresses[j].Device })
	if v.Interfaces == nil { // a Firewall without an internet interface: [] for the UI
		v.Interfaces = []WebProxyListenIface{}
	}
	return v
}

// WebProxyCheckListen validates a selection against what this server has.
func WebProxyCheckListen(ips, ifaces []string, httpsPort, httpPort int) error {
	v := WebProxyListen(wpConfigDirForChecks)
	for _, p := range []int{httpsPort, httpPort} {
		if p == WebProxyPortalPort {
			return fmt.Errorf("port %d is the ZNAS portal's own port: choose another", p)
		}
	}
	have := map[string]bool{}
	for _, a := range v.Addresses {
		have[a.IP] = true
	}
	for _, ip := range ips {
		if !have[ip] {
			return fmt.Errorf("%s is not an address of this server", ip)
		}
	}
	if len(ifaces) > 0 && !v.Firewall {
		return fmt.Errorf("listening on an internet interface needs the Firewall feature")
	}
	wan := map[string]bool{}
	for _, in := range v.Interfaces {
		wan[in.ID] = true
	}
	for _, id := range ifaces {
		if !wan[id] {
			return fmt.Errorf("%q is not an internet interface of the Firewall", id)
		}
	}
	return nil
}

// wpConfigDirForChecks is the portal's config dir (set by the handlers).
var wpConfigDirForChecks string

// SetWebProxyConfigDir records the config dir for listen checks.
func SetWebProxyConfigDir(d string) { wpConfigDirForChecks = d }

// wpPub is one published port: host address:port → container port.
type wpPub struct {
	IP       string
	HostPort int
	CtPort   int
}

// webProxyPubs is every Incus proxy device the settings need: the chosen
// addresses (or the main one when nothing is chosen) with the listening
// ports, and the local DNS addresses with the standard ports too (names
// resolved at home are used without a port).
func webProxyPubs(c *webproxy.Config, primary string) []wpPub {
	https, http := c.Settings.ListenHTTPS(), c.Settings.ListenHTTP()
	var out []wpPub
	seen := map[string]bool{}
	add := func(ip string, hp, cp int) {
		k := fmt.Sprintf("%s:%d", ip, hp)
		if ip == "" || seen[k] {
			return
		}
		seen[k] = true
		out = append(out, wpPub{IP: ip, HostPort: hp, CtPort: cp})
	}
	ips := c.Settings.ListenIPs
	if len(ips) == 0 && len(c.Settings.ListenIfaces) == 0 {
		ips = []string{primary}
	}
	open80 := c.HTTPOpen() // off: no port 80 anywhere
	for _, ip := range ips {
		add(ip, https, 443)
		if open80 {
			add(ip, http, 80)
		}
	}
	for _, t := range c.Settings.LocalDNS {
		add(t.IP, 443, 443)
		if open80 {
			add(t.IP, 80, 80)
		}
		add(t.IP, https, 443)
		if open80 {
			add(t.IP, http, 80)
		}
	}
	return out
}

// webProxyFirewallForwards: the Firewall forwards for the chosen internet
// interfaces (none = remove them).
func webProxyFirewallForwards(c *webproxy.Config, proxyIP string) []NICPortForward {
	if !c.Enabled || len(c.Settings.ListenIfaces) == 0 || proxyIP == "" {
		return nil
	}
	ifs := append([]string{}, c.Settings.ListenIfaces...)
	out := []NICPortForward{
		{SourcePort: c.Settings.ListenHTTPS(), TargetPort: 443, Protocol: "tcp", TargetAddr: proxyIP, Interfaces: ifs},
	}
	if c.HTTPOpen() {
		out = append(out, NICPortForward{SourcePort: c.Settings.ListenHTTP(), TargetPort: 80, Protocol: "tcp", TargetAddr: proxyIP, Interfaces: ifs})
	}
	return out
}

// webProxySyncFirewallForwards publishes (or removes) the interface
// forwards when the Firewall is on.
func webProxySyncFirewallForwards(c *webproxy.Config, proxyIP string) error {
	if !SDNInstanceForwardsActive() {
		return nil
	}
	return SDNSetInstanceForwards(WebProxyInstance, "eth0", webProxyFirewallForwards(c, proxyIP), "webproxy")
}
