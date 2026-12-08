package system

// LAN bridge for one physical NIC ("Make LAN bridge" on the Networking page).
//
// Guests reach the LAN through a Linux bridge holding the physical port. Incus
// can only create such a bridge on a port that has no address, so the port
// that carries the server's own address — usually the only one — needs the
// address moved onto a new host bridge (vmbrN, defined in
// /etc/network/interfaces), the same shape Virtualization setup and the
// appliance's first boot produce.
//
// The address either stays as it is (written as static: a new bridge shows a
// new MAC to the DHCP server, which may hand out another address) or the
// bridge asks DHCP. The switch runs detached (the portal session usually goes
// through this very port) and puts the previous file back when the bridge has
// no address a minute later.

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// LANBridgePlan is what converting one NIC would do (GET) or did (POST).
type LANBridgePlan struct {
	NIC     string   `json:"nic"`
	Bridge  string   `json:"bridge"`
	Address string   `json:"address"` // current IPv4 CIDR on the NIC ("" = none)
	Gateway string   `json:"gateway"`
	DNS     []string `json:"dns"`
	DHCP    bool     `json:"dhcp"` // the NIC gets its address from DHCP today
	Mode    string   `json:"mode"` // chosen: "static" | "dhcp" | "manual"
}

var lanBridgeNICRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)

// PlanLANBridge checks that nic can be bridged and describes the result.
func PlanLANBridge(nic string) (LANBridgePlan, error) {
	p := LANBridgePlan{NIC: nic}
	if !lanBridgeNICRe.MatchString(nic) || virtualIfRe.MatchString(nic) || strings.Contains(nic, ".") {
		return p, fmt.Errorf("%q is not a physical network port", nic)
	}
	if _, err := os.Stat("/sys/class/net/" + nic + "/device"); err != nil {
		return p, fmt.Errorf("%s is not a physical network port", nic)
	}
	if master, err := os.Readlink("/sys/class/net/" + nic + "/master"); err == nil {
		m := master[strings.LastIndex(master, "/")+1:]
		return p, fmt.Errorf("%s is already a port of %s: attach guests to %s", nic, m, m)
	}
	if err := FirewallOwnsNetwork(nic); err != nil {
		return p, err
	}
	if !ifupdownInstalled() {
		return p, fmt.Errorf("this server does not use /etc/network/interfaces: enable Virtualization (it sets up the bridges) instead")
	}
	if m := CheckSudoAccess().Type; m != "root" && m != "all" {
		return p, fmt.Errorf("editing /etc/network/interfaces needs the portal to run as root or with unrestricted sudo")
	}
	data, err := os.ReadFile(hostInterfacesPath)
	if err != nil {
		return p, err
	}
	p.Bridge = nextVMBrName(string(data), liveIfaceNames())

	// Current addressing, from the live port.
	cands, err := detectBridgeCandidates()
	if err != nil {
		return p, err
	}
	for _, c := range cands {
		if c.NIC == nic {
			p.Address = fmt.Sprintf("%s/%d", c.IP, c.Prefix)
			p.Gateway = c.Gateway
			p.DHCP = c.IsDHCP
		}
	}
	if p.Address == "" {
		p.DHCP = ifupdownNICIsDHCP(nic)
	}
	// Another port already holds the default route: a second static
	// default makes ifup fail ("File exists") half-way through the bridge.
	// That port also owns the server-wide DNS.
	other := otherDefaultRouteDev(nic)
	if other != "" {
		p.Gateway = ""
	}
	per, global := snapshotDNS()
	p.DNS = cleanDNSList(per[nic])
	if len(p.DNS) == 0 && other == "" {
		p.DNS = cleanDNSList(global)
	}
	return p, nil
}

// otherDefaultRouteDev names an interface other than nic that carries a
// default route ("" when none).
func otherDefaultRouteDev(nic string) string {
	out, err := exec.Command("ip", "-j", "-4", "route", "show", "default").Output()
	if err != nil {
		return ""
	}
	var routes []ipRouteEntry
	if json.Unmarshal(out, &routes) != nil {
		return ""
	}
	return pickOtherDefault(routes, nic)
}

func pickOtherDefault(routes []ipRouteEntry, nic string) string {
	for _, r := range routes {
		if r.Dev != "" && r.Dev != nic {
			return r.Dev
		}
	}
	return ""
}

// cleanDNSList keeps real IPv4 servers (not the local resolver stub).
func cleanDNSList(in []string) []string {
	var out []string
	for _, s := range in {
		ip := net.ParseIP(s)
		if ip == nil || ip.To4() == nil || ip.IsLoopback() {
			continue
		}
		out = append(out, s)
	}
	return out
}

func liveIfaceNames() map[string]bool {
	m := map[string]bool{}
	if ents, err := os.ReadDir("/sys/class/net"); err == nil {
		for _, e := range ents {
			m[e.Name()] = true
		}
	}
	return m
}

// nextVMBrName returns the first vmbrN used neither by a live interface nor
// by a stanza in the interfaces file.
func nextVMBrName(content string, live map[string]bool) string {
	used := map[string]bool{}
	for k := range live {
		used[k] = true
	}
	for _, line := range strings.Split(content, "\n") {
		if f := strings.Fields(line); len(f) >= 2 {
			used[f[1]] = true
		}
	}
	for i := 0; ; i++ {
		n := fmt.Sprintf("vmbr%d", i)
		if !used[n] {
			return n
		}
	}
}

// buildLANBridgeFile returns the interfaces file with nic turned into a port
// of a new bridge holding the address (pure, for tests).
func buildLANBridgeFile(content string, p LANBridgePlan, k7 bool) (string, error) {
	c := bridgeCandidate{NIC: p.NIC, Bridge: p.Bridge, IsDHCP: true}
	// rewriteInterfacesForBridges strips the NIC's stanzas (keeping its mtu)
	// and appends "NIC manual + bridge"; its bridge is written as DHCP here
	// and the addressing set below, through the same code as the editor.
	out := rewriteInterfacesForBridgesK(content, []bridgeCandidate{c}, k7)
	if p.Mode == "dhcp" {
		return out, nil
	}
	cfg := HostBridgeConfig{Name: p.Bridge, Mode: p.Mode, Address: p.Address, Gateway: p.Gateway, DNS: p.DNS}
	res, ok := rewriteBridgeAddressing(out, cfg)
	if !ok {
		return "", fmt.Errorf("internal: bridge stanza missing")
	}
	return res, nil
}

// CreateLANBridge writes the new interfaces file and switches the port over
// in the background. mode: "static" (keep the current address), "dhcp" or
// "manual" (no address on the bridge — the server is reached another way).
func CreateLANBridge(nic, mode string) (LANBridgePlan, error) {
	p, err := PlanLANBridge(nic)
	if err != nil {
		return p, err
	}
	switch mode {
	case "static":
		if p.Address == "" {
			return p, fmt.Errorf("%s has no IPv4 address to keep: choose DHCP or no address", nic)
		}
	case "dhcp", "manual":
	default:
		return p, fmt.Errorf("mode must be static, dhcp or manual")
	}
	p.Mode = mode
	if mode != "static" {
		p.Address, p.Gateway = "", ""
		if mode == "dhcp" {
			p.DNS = nil
		}
	}

	data, err := os.ReadFile(hostInterfacesPath)
	if err != nil {
		return p, err
	}
	body, err := buildLANBridgeFile(string(data), p, kernelGTE7())
	if err != nil {
		return p, err
	}
	stamp := time.Now().Unix()
	backup := fmt.Sprintf("%s.pre-%s-%d", hostInterfacesPath, p.Bridge, stamp)
	staged := fmt.Sprintf("%s.new-%s", hostInterfacesPath, p.Bridge)
	if err := writeInterfacesFile(backup, data); err != nil {
		return p, fmt.Errorf("backup: %w", err)
	}
	if err := writeInterfacesFile(staged, []byte(body)); err != nil {
		return p, fmt.Errorf("write: %w", err)
	}
	if err := startLANBridgeSwitch(p, staged, backup); err != nil {
		return p, err
	}
	return p, nil
}

// lanBridgeScript is the detached switch. The port goes down while the OLD
// file still describes it (so ifdown stops its DHCP client), then the new
// file goes in and the port and bridge come up. With no address on the
// bridge after 60 s (static/DHCP modes), the old file is put back and the
// port brought up as before.
func lanBridgeScript(p LANBridgePlan, staged, backup, sudo string) string {
	nic, br := shellQuote(p.NIC), shellQuote(p.Bridge)
	wait := "true"
	if p.Mode != "manual" {
		wait = fmt.Sprintf(`ok=0; for i in $(seq 1 60); do if ip -4 -o addr show dev %s 2>/dev/null | grep -q inet; then ok=1; break; fi; sleep 1; done; [ "$ok" = 1 ]`, br)
	}
	return fmt.Sprintf(`sleep 2
%[1]sifdown --force %[2]s
%[1]scp %[4]s %[6]s && %[1]srm -f %[4]s
sleep 3
%[1]sifup %[2]s || %[1]sifup --force %[2]s
%[1]sifup %[3]s || %[1]sifup --force %[3]s
if %[7]s; then
  echo "bridge %[8]s is up"
else
  echo "bridge %[8]s has no address: restoring the previous configuration"
  %[1]sifdown --force %[3]s
  %[1]sifdown --force %[2]s
  %[1]scp %[5]s %[6]s
  %[1]sip link set %[2]s nomaster 2>/dev/null
  %[1]sip link delete %[3]s type bridge 2>/dev/null
  sleep 3
  %[1]sifup --force %[2]s
  echo restored
fi`, sudo, nic, br, shellQuote(staged), shellQuote(backup), shellQuote(hostInterfacesPath), wait, p.Bridge)
}

func startLANBridgeSwitch(p LANBridgePlan, staged, backup string) error {
	sudo := ""
	if os.Getuid() != 0 {
		sudo = "sudo -n "
	}
	logPath := netPendingDir + "/zfsnas-lanbridge-" + p.Bridge + ".log"
	cmd := exec.Command("sh", "-c", fmt.Sprintf("{ date; %s; } >%s 2>&1", lanBridgeScript(p, staged, backup, sudo), shellQuote(logPath)))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}
