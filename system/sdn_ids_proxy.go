package system

// Intrusion detection together with the web proxy: what should be turned on
// so that attacks sent through the proxy are seen (the notice on the Web
// Proxy and Intrusion detection pages).

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"

	"zfsnas/internal/sdn"
	"zfsnas/internal/webproxy"
)

// sdnWebProxyOn: is the Web Proxy feature on? (a var for tests)
var sdnWebProxyOn = func() bool {
	c, err := webproxy.Load(sdnConfigDir)
	return err == nil && c.Enabled
}

// SDNIDSProxyAdvice is what intrusion detection lacks to watch the web proxy.
type SDNIDSProxyAdvice struct {
	Categories []string        `json:"categories"`  // ET Open groups to add
	Network    *sdn.IDSNetwork `json:"network"`     // the proxy's network, when not watched
	Hosts      int             `json:"hosts"`       // web addresses in use
	HTTPSHosts int             `json:"https_hosts"` // of those, reached over HTTPS: cannot be inspected
}

// Items names each missing part, to remember which ones the user ignored.
func (a SDNIDSProxyAdvice) Items() []string {
	out := []string{}
	for _, c := range a.Categories {
		out = append(out, "category:"+c)
	}
	if a.Network != nil {
		out = append(out, "network:"+a.Network.Name)
	}
	return out
}

// SDNIDSProxyAdviceFor compares the running configuration with what the web
// proxy needs. ok is false when there is nothing to advise on: Web Proxy or
// intrusion detection off.
func SDNIDSProxyAdviceFor(c *sdn.Config) (a SDNIDSProxyAdvice, ok bool) {
	a.Categories = []string{}
	if c == nil || !c.IDS.Enabled || !sdnWebProxyOn() {
		return a, false
	}
	groups := SDNIDSReadState().Groups
	for _, g := range sdn.IDSProxyCategories {
		if !slices.Contains(c.IDS.Categories, g) && (len(groups) == 0 || slices.Contains(groups, g)) {
			a.Categories = append(a.Categories, g)
		}
	}
	if n, found := sdnIDSProxyNetwork(); found && !slices.Contains(c.IDSDevices(), n.Name) {
		a.Network = &n
	}
	if wc, err := webproxy.Load(sdnConfigDir); err == nil {
		for _, h := range wc.Hosts {
			if h.Enabled {
				a.Hosts++
				if strings.EqualFold(h.Target.Scheme, "https") {
					a.HTTPSHosts++
				}
			}
		}
	}
	return a, true
}

// sdnIDSProxyNetwork: the Incus-managed bridge the web proxy sits on. Not
// found when the proxy is on something Suricata cannot be told to watch as
// an Incus network. (a var for tests)
var sdnIDSProxyNetwork = func() (sdn.IDSNetwork, bool) {
	if !IncusUsable() {
		return sdn.IDSNetwork{}, false
	}
	out, err := webProxyIncus("query", "/1.0/instances/"+WebProxyInstance)
	if err != nil {
		return sdn.IDSNetwork{}, false
	}
	var inst struct {
		ExpandedDevices map[string]map[string]string `json:"expanded_devices"`
	}
	if json.Unmarshal(out, &inst) != nil {
		return sdn.IDSNetwork{}, false
	}
	name := inst.ExpandedDevices["eth0"]["network"]
	nets, err := sdnIncusNetList()
	if name == "" || err != nil {
		return sdn.IDSNetwork{}, false
	}
	for _, n := range nets {
		if n.Name != name || !n.Managed || n.Type != "bridge" {
			continue
		}
		if pfx, err := netip.ParsePrefix(n.Config["ipv4.address"]); err == nil {
			return sdn.IDSNetwork{Name: name, Subnet: pfx.Masked().String()}, true
		}
	}
	return sdn.IDSNetwork{}, false
}
