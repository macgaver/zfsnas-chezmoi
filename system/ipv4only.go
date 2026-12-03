package system

import (
	"log"
	"os"
	"regexp"
	"strings"
	"time"

	"zfsnas/internal/sdn"
)

// ZNAS is IPv4-only: every interface it creates or configures in
// /etc/network/interfaces gets IPv6 turned off as it comes up. The slash
// form of the key works for dotted names (eth0.100); "|| true" so a kernel
// without IPv6 (ipv6.disable=1) never fails the bring-up.
func ipv6OffLine(dev string) string {
	return "    post-up sysctl -q -w net/ipv6/conf/" + dev + "/disable_ipv6=1 || true\n"
}

// hasIPv6Off: the stanza lines already turn IPv6 off.
func hasIPv6Off(lines []string) bool {
	for _, l := range lines {
		if strings.Contains(l, "disable_ipv6") {
			return true
		}
	}
	return false
}

var ipv4OnlyIfaceRe = regexp.MustCompile(`^\s*iface\s+(\S+)\s+(\S+)\s+(\S+)`)

// addIPv6OffLines gives every IPv4 stanza of an interfaces file the
// IPv6-off line it lacks — not loopback, not PPPoE, not the Firewall's own
// blocks (they turn IPv6 off themselves) — and lists the devices whose
// IPv6 must go now: those stanzas' interfaces and their bridge ports.
func addIPv6OffLines(file string) (string, []string) {
	lines := strings.Split(file, "\n")
	var out, devs []string
	seen := map[string]bool{}
	addDev := func(d string) {
		if d != "" && d != "lo" && !seen[d] {
			seen[d] = true
			devs = append(devs, d)
		}
	}
	inBlock := false
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		out = append(out, l)
		switch {
		case strings.HasPrefix(l, sdn.BlockStart):
			inBlock = true
			continue
		case l == sdn.BlockEnd:
			inBlock = false
			continue
		}
		m := ipv4OnlyIfaceRe.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		dev, family, method := m[1], m[2], m[3]
		// The stanza's option lines: indented, up to the next keyword.
		j := i + 1
		last := i
		for j < len(lines) {
			t := strings.TrimSpace(lines[j])
			if t != "" && (lines[j][0] != ' ' && lines[j][0] != '\t') {
				break
			}
			if t != "" {
				last = j
			}
			j++
		}
		body := lines[i+1 : last+1]
		for _, b := range body {
			if f := strings.Fields(b); len(f) > 1 && (f[0] == "bridge_ports" || f[0] == "bridge-ports") {
				for _, p := range f[1:] {
					if p != "none" {
						addDev(p)
					}
				}
			}
		}
		if dev == "lo" || family != "inet" || method == "ppp" || method == "loopback" {
			continue
		}
		addDev(dev)
		out = append(out, body...)
		if !inBlock && !hasIPv6Off(body) {
			out = append(out, strings.TrimRight(ipv6OffLine(dev), "\n"))
		}
		i = last
	}
	return strings.Join(out, "\n"), devs
}

// IPv4OnlyCleanup brings interfaces configured before ZNAS was IPv4-only
// into line, at every start (it does nothing once done): their stanzas get
// the IPv6-off line, IPv6 goes off on them and their bridge ports now, and
// the VMs & Containers networks lose any IPv6 address.
func IPv4OnlyCleanup() {
	b, err := os.ReadFile(hostInterfacesPath)
	if err == nil {
		next, devs := addIPv6OffLines(string(b))
		if next != string(b) {
			if err := writeInterfacesFile(hostInterfacesPath, []byte(next)); err != nil {
				log.Printf("[ipv4-only] could not update %s: %v", hostInterfacesPath, err)
			} else {
				log.Printf("[ipv4-only] IPv6 turned off in the stanzas of %s", hostInterfacesPath)
			}
		}
		for _, d := range devs {
			v, err := os.ReadFile("/proc/sys/net/ipv6/conf/" + d + "/disable_ipv6")
			if err != nil || strings.TrimSpace(string(v)) != "0" {
				continue // no such device, no IPv6, or already off
			}
			if _, err := sdnRun.Run(nil, "sysctl", "-q", "-w", "net/ipv6/conf/"+d+"/disable_ipv6=1"); err != nil {
				log.Printf("[ipv4-only] %s: %v", d, err)
			} else {
				log.Printf("[ipv4-only] IPv6 turned off on %s", d)
			}
		}
	}
	if !LXDAvailableTimeout(5 * time.Second) {
		return
	}
	nets, err := LXDListNetworkInfos()
	if err != nil {
		return
	}
	for _, n := range nets {
		if !n.Managed {
			continue
		}
		if v := sdnIncusNetKey(n.Name, "ipv6.address"); v == "" || v == "none" {
			continue
		}
		if err := lxdNetworkIPv6Off(n.Name); err != nil {
			log.Printf("[ipv4-only] network %s: %v", n.Name, err)
		} else {
			log.Printf("[ipv4-only] IPv6 turned off on network %s", n.Name)
		}
	}
}
