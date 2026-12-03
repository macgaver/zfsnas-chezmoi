package system

import (
	"fmt"
	"strconv"
	"strings"

	"zfsnas/internal/sdn"
)

// sdnIncusSetMTU sets (or, with 0, unsets) an Incus network's bridge.mtu.
var sdnIncusSetMTU = func(name string, mtu int) error {
	args := []string{"network", "unset", name, "bridge.mtu"}
	if mtu > 0 {
		args = []string{"network", "set", name, "bridge.mtu", strconv.Itoa(mtu)}
	}
	_, err := sdnRun.Run(nil, "incus", args...)
	return err
}

// sdnApplyMTU gives the ports and bridges the Firewall adopted the MTU of
// their interface: in their own stanza and live, a bridge's ports first (a
// bridge is no larger than its ports). An MTU taken out of the
// configuration goes back to the default. The interfaces the Firewall
// creates carry theirs in their block; an Incus network gets bridge.mtu.
// links=false (boot revert): the file only.
func sdnApplyMTU(prev, next *sdn.Config, res *SDNApplyResult, links bool) {
	file := string(mustRead(hostInterfacesPath))
	orig := file
	for _, n := range next.Interfaces {
		if n.Owned || n.Disabled || n.PortBridged() {
			continue
		}
		had := 0
		if prev != nil {
			if p := prev.InterfaceByID(n.ID); p != nil && p.Device == n.Device {
				had = p.MTU
			}
		}
		if n.MTU == 0 && had == 0 {
			continue
		}
		switch n.Kind {
		case "incus":
			if !links || (n.MTU == had && int(readSysInt(n.Device, "mtu")) == n.MTU) {
				continue
			}
			if err := sdnIncusSetMTU(n.Device, n.MTU); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("%s: MTU: %v", n.Name, err))
			}
			continue
		case "physical", "bridge":
		default:
			continue
		}
		target := n.MTU
		if target == 0 {
			target = 1500
		}
		devs := append(parseHostBridgeConfig([]byte(file), n.Device).Ports, n.Device)
		for _, d := range devs {
			file = setStanzaMTU(file, d, n.MTU)
		}
		if !links {
			continue
		}
		for _, d := range devs {
			if d == "none" || !sysExists(d, "") {
				continue
			}
			if int(readSysInt(d, "mtu")) == target {
				continue
			}
			if _, err := sdnRun.Run(nil, "ip", "link", "set", "dev", d, "mtu", strconv.Itoa(target)); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("%s: MTU %d on %s: %v", n.Name, target, d, err))
			}
		}
	}
	if file != orig {
		if err := sdnWriteInterfaces(hostInterfacesPath, []byte(file)); err != nil {
			res.Warnings = append(res.Warnings, "MTU: write interfaces: "+err.Error())
		}
	}
}

// setStanzaMTU sets the mtu line of dev's stanza (0 removes it), adding a
// stanza without address for a port that has none.
func setStanzaMTU(file, dev string, mtu int) string {
	lines := strings.Split(file, "\n")
	for i, l := range lines {
		m := ipv4OnlyIfaceRe.FindStringSubmatch(l)
		if m == nil || m[1] != dev || m[2] != "inet" {
			continue
		}
		j := i + 1
		var body []string
		for j < len(lines) && (lines[j] == "" || lines[j][0] == ' ' || lines[j][0] == '\t') {
			if f := strings.Fields(lines[j]); len(f) == 0 || f[0] != "mtu" {
				body = append(body, lines[j])
			}
			j++
		}
		// trailing blank lines stay after the stanza
		k := len(body)
		for k > 0 && strings.TrimSpace(body[k-1]) == "" {
			k--
		}
		stanza := append([]string{l}, body[:k]...)
		if mtu > 0 {
			stanza = append([]string{l, fmt.Sprintf("    mtu %d", mtu)}, body[:k]...)
		}
		out := append(append(append([]string{}, lines[:i]...), stanza...), body[k:]...)
		return strings.Join(append(out, lines[j:]...), "\n")
	}
	if mtu == 0 {
		return file
	}
	return strings.TrimRight(file, "\n") + fmt.Sprintf("\n\nauto %s\niface %s inet manual\n    mtu %d\n%s", dev, dev, mtu, ipv6OffLine(dev))
}
