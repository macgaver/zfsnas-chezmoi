package system

// Pinned network interface names.
//
// Debian and Ubuntu name a NIC after its PCI path (enp5s0f0 = bus 5, slot 0,
// function 0). Adding or removing a PCI card (a GPU, an HBA) can renumber the
// buses, and every NIC behind them comes back under a new name: bridges, VLAN
// ports and Incus networks that name the old one silently lose the network.
//
// A pin ties a NIC's current name to its hardware (permanent) MAC address, in
// one udev rules file the portal owns. udev applies it at every boot, also in
// the initramfs (initramfs-tools copies custom rules from /etc/udev/rules.d),
// so the NIC keeps its name whatever happens to the PCI layout. On the USB
// appliance the file is persisted by the image (persist-manifest.txt).

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// NICNamesRulesPath is the one file holding every pin. A fixed path, so the
// hardened sudoers can grant exactly it.
const NICNamesRulesPath = "/etc/udev/rules.d/70-znas-nic-names.rules"

// NICInfo is one physical network card of this host.
type NICInfo struct {
	Name    string `json:"name"`
	MAC     string `json:"mac"`      // permanent (hardware) address
	DevPort string `json:"dev_port"` // set when another port shares the MAC
	Driver  string `json:"driver,omitempty"`
	PCI     string `json:"pci,omitempty"`  // bus address, when on PCI
	State   string `json:"state"`          // operstate: up, down, …
	Pinned  bool   `json:"pinned"`         // a pin keeps this name for this MAC
	PinName string `json:"pin_name"`       // name pinned for this MAC ("" = none)
	Note    string `json:"note,omitempty"` // why it cannot be pinned
}

// NICPin is one rule of the file.
type NICPin struct {
	MAC     string `json:"mac"`
	DevPort string `json:"dev_port,omitempty"`
	Name    string `json:"name"`
	Present bool   `json:"present"` // a card with this MAC is in the host now
}

// NICNamesStatus is what the Settings card shows.
type NICNamesStatus struct {
	NICs      []NICInfo `json:"nics"`
	Pins      []NICPin  `json:"pins"`
	Unpinned  int       `json:"unpinned"` // pinnable NICs without a pin
	Appliance bool      `json:"appliance"`
	// Persisted is false on an appliance image too old to keep the rules
	// file across reboots: pinning is refused there.
	Persisted bool          `json:"persisted"`
	BootImage BootImageInfo `json:"boot_image"`
}

// BootImageInfo: refresh of the initramfs after a change (hosts only).
type BootImageInfo struct {
	State string    `json:"state"` // "", "running", "ok", "error", "skipped"
	Error string    `json:"error,omitempty"`
	At    time.Time `json:"at,omitempty"`
}

var (
	nicNamesMu  sync.Mutex
	bootImageMu sync.Mutex
	bootImage   BootImageInfo
)

var nicNameRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)

// ruleRe parses the lines this file writes.
var ruleRe = regexp.MustCompile(`ATTR\{address\}=="([0-9a-f:]{17})"(?:,\s*ATTR\{dev_port\}=="(\d+)")?.*NAME="([^"]+)"`)

func parseNICPins(content string) []NICPin {
	var pins []NICPin
	for _, l := range strings.Split(content, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if m := ruleRe.FindStringSubmatch(l); m != nil {
			pins = append(pins, NICPin{MAC: m[1], DevPort: m[2], Name: m[3]})
		}
	}
	return pins
}

// renderNICPins writes the rules file. DRIVERS=="?*" limits a rule to a real
// card: VLAN ports, bridges and bonds can carry the same MAC but have no
// driver behind them, and must never take the card's name.
func renderNICPins(pins []NICPin) string {
	var b strings.Builder
	b.WriteString("# Managed by ZNAS (Settings > General > Network Interface Names).\n")
	b.WriteString("# Keeps each network card's name tied to its hardware MAC address, so adding\n")
	b.WriteString("# or removing a PCI device cannot rename it. Edit from the portal.\n")
	sort.Slice(pins, func(i, j int) bool { return pins[i].Name < pins[j].Name })
	for _, p := range pins {
		match := fmt.Sprintf(`ATTR{address}=="%s"`, p.MAC)
		if p.DevPort != "" {
			match += fmt.Sprintf(`, ATTR{dev_port}=="%s"`, p.DevPort)
		}
		fmt.Fprintf(&b, "SUBSYSTEM==\"net\", ACTION==\"add\", DRIVERS==\"?*\", ATTR{type}==\"1\", %s, NAME=\"%s\"\n", match, p.Name)
	}
	return b.String()
}

// writeNICPinsFile: through tee on the fixed path the sudoers grants.
var writeNICPinsFile = func(content string) error {
	if os.Getuid() == 0 {
		return os.WriteFile(NICNamesRulesPath, []byte(content), 0644)
	}
	cmd := exec.Command("sudo", "/usr/bin/tee", NICNamesRulesPath)
	cmd.Stdin = strings.NewReader(content)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("write %s: %s", NICNamesRulesPath, nicTail(string(out), 2))
	}
	return nil
}

func readNICPins() []NICPin { return readNICPinsFn() }

var readNICPinsFn = func() []NICPin {
	data, err := os.ReadFile(NICNamesRulesPath)
	if err != nil {
		return nil
	}
	return parseNICPins(string(data))
}

// ipLink is the part of `ip -j -d link` used here.
type ipLink struct {
	Ifname    string `json:"ifname"`
	Address   string `json:"address"`
	Permaddr  string `json:"permaddr"`
	LinkType  string `json:"link_type"`
	Operstate string `json:"operstate"`
}

// listNICsRaw: the physical Ethernet cards (a driver-backed device, not an
// SR-IOV virtual function, with a hardware MAC).
var listNICsRaw = func() ([]NICInfo, error) {
	out, err := exec.Command("ip", "-j", "-d", "link", "show").Output()
	if err != nil {
		return nil, fmt.Errorf("ip link: %w", err)
	}
	var links []ipLink
	if err := json.Unmarshal(out, &links); err != nil {
		return nil, fmt.Errorf("ip link: %w", err)
	}
	var nics []NICInfo
	for _, l := range links {
		sys := "/sys/class/net/" + l.Ifname
		if l.LinkType != "ether" {
			continue
		}
		if _, err := os.Stat(sys + "/device"); err != nil {
			continue // virtual: bridge, VLAN, veth, tap, bond…
		}
		if _, err := os.Stat(sys + "/device/physfn"); err == nil {
			continue // SR-IOV VF: its MAC is assigned, not burned in
		}
		n := NICInfo{Name: l.Ifname, MAC: strings.ToLower(l.Address), State: strings.ToLower(l.Operstate)}
		if l.Permaddr != "" {
			n.MAC = strings.ToLower(l.Permaddr) // enslaved to a bond: the address moved
		} else if t, _ := os.ReadFile(sys + "/addr_assign_type"); strings.TrimSpace(string(t)) != "0" && strings.TrimSpace(string(t)) != "" {
			n.Note = "no fixed hardware MAC address"
		}
		if d, err := os.Readlink(sys + "/device/driver"); err == nil {
			n.Driver = filepath.Base(d)
		}
		if d, err := os.Readlink(sys + "/device"); err == nil {
			if b := filepath.Base(d); strings.Count(b, ":") == 2 {
				n.PCI = b
			}
		}
		if p, err := os.ReadFile(sys + "/dev_port"); err == nil {
			n.DevPort = strings.TrimSpace(string(p))
		}
		nics = append(nics, n)
	}
	return nics, nil
}

// annotateNICs fills Pinned/PinName and marks pins whose card is present.
// dev_port is kept only where several cards share one MAC.
func annotateNICs(nics []NICInfo, pins []NICPin) ([]NICInfo, []NICPin, int) {
	macCount := map[string]int{}
	for _, n := range nics {
		macCount[n.MAC]++
	}
	unpinned := 0
	for i := range nics {
		n := &nics[i]
		if macCount[n.MAC] < 2 {
			n.DevPort = ""
		}
		for j := range pins {
			p := &pins[j]
			if p.MAC == n.MAC && p.DevPort == n.DevPort {
				p.Present = true
				n.PinName = p.Name
				n.Pinned = p.Name == n.Name
			}
		}
		if !n.Pinned && n.Note == "" {
			unpinned++
		}
	}
	return nics, pins, unpinned
}

// NICNamesState reports the cards and the pins.
func NICNamesState() (NICNamesStatus, error) {
	nics, err := listNICsRaw()
	if err != nil {
		return NICNamesStatus{}, err
	}
	st := NICNamesStatus{Appliance: ApplianceMode(), Persisted: nicNamesPersisted()}
	st.NICs, st.Pins, st.Unpinned = annotateNICs(nics, readNICPins())
	bootImageMu.Lock()
	st.BootImage = bootImage
	bootImageMu.Unlock()
	return st, nil
}

// nicNamesPersisted: on the appliance, /etc is rebuilt at every boot, so the
// rules file only survives when the image bind-mounts it from the persistent
// store (images built with it in persist-manifest.txt). Always true on a host.
func nicNamesPersisted() bool {
	if !ApplianceMode() {
		return true
	}
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(data), "\n") {
		if f := strings.Fields(l); len(f) > 4 && f[4] == NICNamesRulesPath {
			return true
		}
	}
	return false
}

// PinNICNames pins the named cards to their current names (all pinnable
// cards when names is empty). Already-pinned cards are left as they are.
func PinNICNames(names []string) (int, error) {
	nicNamesMu.Lock()
	defer nicNamesMu.Unlock()
	if !nicNamesPersisted() {
		return 0, fmt.Errorf("this appliance image cannot keep pinned names across reboots: upgrade the image first (Settings > Platform)")
	}
	nics, err := listNICsRaw()
	if err != nil {
		return 0, err
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	nics, pins, _ := annotateNICs(nics, readNICPins())
	added := 0
	for _, n := range nics {
		if (len(want) > 0 && !want[n.Name]) || n.Pinned {
			continue
		}
		if n.Note != "" || !nicNameRe.MatchString(n.Name) {
			if len(want) > 0 {
				return 0, fmt.Errorf("%s cannot be pinned: %s", n.Name, firstNonEmpty(n.Note, "unsupported name"))
			}
			continue
		}
		// Replace a pin for this card under another name, and any pin of
		// another card under this name (that card is gone or renamed).
		kept := pins[:0]
		for _, p := range pins {
			if (p.MAC == n.MAC && p.DevPort == n.DevPort) || p.Name == n.Name {
				continue
			}
			kept = append(kept, p)
		}
		pins = append(kept, NICPin{MAC: n.MAC, DevPort: n.DevPort, Name: n.Name})
		added++
	}
	if added == 0 {
		return 0, nil
	}
	return added, writeNICPins(pins)
}

// UnpinNICNames removes the pins of the given MAC addresses (all when empty).
func UnpinNICNames(macs []string) (int, error) {
	nicNamesMu.Lock()
	defer nicNamesMu.Unlock()
	drop := map[string]bool{}
	for _, m := range macs {
		drop[strings.ToLower(m)] = true
	}
	pins := readNICPins()
	kept := pins[:0]
	for _, p := range pins {
		if len(drop) == 0 || drop[p.MAC] {
			continue
		}
		kept = append(kept, p)
	}
	removed := len(pins) - len(kept)
	if removed == 0 {
		return 0, nil
	}
	return removed, writeNICPins(kept)
}

// writeNICPins rewrites the file in place (never removed: on the appliance
// it is a bind mount) and refreshes the boot image so the initramfs names
// the cards the same way.
func writeNICPins(pins []NICPin) error {
	usb, err := readUSBBlocks()
	if err != nil {
		return err
	}
	return writeNICRules(pins, usb)
}

// writeNICRules writes the whole file: the pins, then the USB devices
// reserved for VMs (usb_passthrough.go).
func writeNICRules(pins []NICPin, usb []string) error {
	if err := writeNICPinsFile(renderNICPins(pins) + renderUSBBlocks(usb)); err != nil {
		return err
	}
	refreshBootImage()
	return nil
}

// refreshBootImage runs update-initramfs -u in the background (it takes up
// to a minute). Skipped on the appliance: its boot image is the read-only
// ISO's, and the persisted rules are in place before udev names the cards.
var refreshBootImage = refreshBootImageReal

// RetryBootImage runs the boot image refresh again (after a failure). At
// boot the cards are named by the boot image's copy of the rules, so until
// it is refreshed the previous names stay in force.
func RetryBootImage() { refreshBootImage() }

func refreshBootImageReal() {
	bootImageMu.Lock()
	defer bootImageMu.Unlock()
	if ApplianceMode() {
		bootImage = BootImageInfo{State: "skipped", At: time.Now()}
		return
	}
	if _, err := exec.LookPath("update-initramfs"); err != nil {
		if _, err := os.Stat("/usr/sbin/update-initramfs"); err != nil {
			bootImage = BootImageInfo{State: "skipped", At: time.Now()}
			return
		}
	}
	if bootImage.State == "running" {
		bootImageAgain = true
		return
	}
	bootImage = BootImageInfo{State: "running", At: time.Now()}
	go runBootImageRefresh()
}

var bootImageAgain bool

func runBootImageRefresh() {
	for {
		out, err := exec.Command("sudo", "/usr/sbin/update-initramfs", "-u").CombinedOutput()
		bootImageMu.Lock()
		if bootImageAgain { // changed again while it ran
			bootImageAgain = false
			bootImageMu.Unlock()
			continue
		}
		if err != nil {
			bootImage = BootImageInfo{State: "error", Error: nicTail(string(out), 3), At: time.Now()}
		} else {
			bootImage = BootImageInfo{State: "ok", At: time.Now()}
		}
		bootImageMu.Unlock()
		return
	}
}

// nicTail: the last n lines of a command's output, on one line.
func nicTail(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, " / ")
}
