package system

// Notices a UPS plugged in over USB that NUT is not set up for, by reading
// sysfs only: no scan, no sudo, cheap enough for the status poll.

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// USBUPS is a UPS seen on a USB port.
type USBUPS struct {
	ID   string `json:"id"` // vendor:product
	Name string `json:"name"`
}

// The start of the HID report descriptor of a UPS: usage page "Power Device"
// (0x84), usage "UPS" (0x04).
var hidUPSPrefix = []byte{0x05, 0x84, 0x09, 0x04}

var nutUSBRuleRe = regexp.MustCompile(`ATTRS?\{idVendor\}=="([0-9a-fA-F]{4})".*ATTRS?\{idProduct\}=="([0-9a-fA-F]{4})"`)

// nutKnownUSBIDs: the USB UPS models NUT supports, from the udev rules its
// package ships. Finds the ones that do not present themselves as a HID UPS.
func nutKnownUSBIDs(root string) map[string]bool {
	ids := map[string]bool{}
	for _, dir := range []string{"usr/lib/udev/rules.d", "lib/udev/rules.d"} {
		files, _ := filepath.Glob(filepath.Join(root, dir, "*nut-usbups.rules"))
		for _, f := range files {
			data, _ := os.ReadFile(f)
			for _, l := range strings.Split(string(data), "\n") {
				if m := nutUSBRuleRe.FindStringSubmatch(l); m != nil && !strings.HasPrefix(strings.TrimSpace(l), "#") {
					ids[strings.ToLower(m[1]+":"+m[2])] = true
				}
			}
		}
	}
	return ids
}

func isHIDUPS(devDir string) bool {
	// <device>/<interface>/<hid device>/report_descriptor
	descs, _ := filepath.Glob(filepath.Join(devDir, "*:*", "*", "report_descriptor"))
	for _, d := range descs {
		if data, err := os.ReadFile(d); err == nil && bytes.HasPrefix(data, hidUPSPrefix) {
			return true
		}
	}
	return false
}

// detectUSBUPS is DetectUSBUPS below a given root (tests).
func detectUSBUPS(root string, skip []string) []USBUPS {
	known := nutKnownUSBIDs(root)
	var out []USBUPS
	devs, _ := filepath.Glob(filepath.Join(root, "sys/bus/usb/devices/*"))
	for _, d := range devs {
		if strings.Contains(filepath.Base(d), ":") {
			continue // an interface, not a device
		}
		vid, pid := readSysStr(filepath.Join(d, "idVendor")), readSysStr(filepath.Join(d, "idProduct"))
		id := strings.ToLower(vid + ":" + pid)
		if !usbFullIDRe.MatchString(id) || slices.Contains(skip, id) || !(known[id] || isHIDUPS(d)) {
			continue
		}
		maker, name := readSysStr(filepath.Join(d, "manufacturer")), readSysStr(filepath.Join(d, "product"))
		if !strings.HasPrefix(name, maker) { // some repeat the maker in the product name
			name = strings.TrimSpace(maker + " " + name)
		}
		if name == "" {
			name = id
		}
		u := USBUPS{ID: id, Name: name}
		if !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	return out
}

// DetectUSBUPS lists the UPSes on USB, without those passed through to a VM
// and the given IDs.
func DetectUSBUPS(ignored []string) []USBUPS {
	vm, _ := readUSBBlocks()
	return detectUSBUPS("/", append(vm, ignored...))
}
