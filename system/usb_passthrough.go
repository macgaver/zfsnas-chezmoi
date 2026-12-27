package system

// Host drivers kept off the USB devices reserved for VMs.
//
// At boot, udev loads the host driver of every USB device, before any VM
// starts. QEMU detaches that driver later, but a device whose driver uploads
// firmware (Bluetooth chips, tuners, …) has already been initialized by the
// host, and the guest's own driver then times out on it (error -110).
//
// A udev rule per vendor:product ID stops the driver from being loaded for
// these devices. The rules share the file of the pinned interface names
// (nicnames.go): it is the one udev file the USB appliance keeps across
// reboots, in place before udev starts, and a hardened sudoers grants it.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

var usbBlockRe = regexp.MustCompile(`ATTRS\{idVendor\}=="([0-9a-f]{4})", ATTRS\{idProduct\}=="([0-9a-f]{4})", RUN:=`)

var usbFullIDRe = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{4}$`)

// parseUSBBlocks returns the "vendor:product" IDs of the file's USB rules.
func parseUSBBlocks(content string) []string {
	var ids []string
	for _, l := range strings.Split(content, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		if m := usbBlockRe.FindStringSubmatch(l); m != nil {
			ids = append(ids, m[1]+":"+m[2])
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// renderUSBBlocks: udev does not allow changing MODALIAS, so the rule closes
// the list of actions (RUN:=) before 80-drivers.rules adds "kmod load" to it.
// Input devices (03), storage (08) and hubs (09) keep their driver: they
// detach cleanly, and the host may boot from or be typed on with a device of
// the same model.
func renderUSBBlocks(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("# USB devices passed through to a VM: the host must not load its driver for\n")
	b.WriteString("# them. Updated by ZNAS from the VMs' USB Passthrough lists.\n")
	for _, id := range ids {
		v, p, _ := strings.Cut(id, ":")
		fmt.Fprintf(&b, "ACTION==\"add\", SUBSYSTEM==\"usb\", ENV{DEVTYPE}==\"usb_interface\", ATTR{bInterfaceClass}!=\"03|08|09\", ATTRS{idVendor}==\"%s\", ATTRS{idProduct}==\"%s\", RUN:=\"/usr/bin/true\"\n", v, p)
	}
	return b.String()
}

// readUSBBlocks reads the IDs now in the rules file (none when it is absent).
var readUSBBlocks = func() ([]string, error) {
	data, err := os.ReadFile(NICNamesRulesPath)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return parseUSBBlocks(string(data)), nil
}

// vmUSBIDs lists the USB IDs passed through to a VM, running or not.
// Containers are left out: they use the device through the host's driver.
func vmUSBIDs(instances []byte) ([]string, error) {
	var list []struct {
		Type    string                       `json:"type"`
		Devices map[string]map[string]string `json:"expanded_devices"`
	}
	if err := json.Unmarshal(instances, &list); err != nil {
		return nil, err
	}
	var ids []string
	for _, in := range list {
		if in.Type != "virtual-machine" {
			continue
		}
		for _, d := range in.Devices {
			id := strings.ToLower(d["vendorid"] + ":" + d["productid"])
			if d["type"] == "usb" && usbFullIDRe.MatchString(id) {
				ids = append(ids, id)
			}
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

var listInstancesForUSB = func() ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "incus", "query", "/1.0/instances?recursion=1&all-projects=true").Output()
}

// SyncUSBPassthroughDrivers brings the rules in line with the VMs. When Incus
// does not answer nothing changes: a rule is only dropped on a real answer.
func SyncUSBPassthroughDrivers() error {
	nicNamesMu.Lock()
	defer nicNamesMu.Unlock()
	raw, err := listInstancesForUSB()
	if err != nil {
		return fmt.Errorf("list instances: %w", err)
	}
	want, err := vmUSBIDs(raw)
	if err != nil {
		return fmt.Errorf("list instances: %w", err)
	}
	have, err := readUSBBlocks()
	if err != nil {
		return err
	}
	if slices.Equal(want, have) {
		return nil
	}
	if !nicNamesPersisted() {
		return fmt.Errorf("this appliance image cannot keep the setting across reboots: upgrade the image (Settings > Platform)")
	}
	if err := writeNICRules(readNICPins(), want); err != nil {
		return err
	}
	log.Printf("[usb] devices reserved for VMs, no host driver from the next boot: [%s]", strings.Join(want, " "))
	return nil
}

var (
	usbSyncOnce    sync.Once
	usbSyncLogMu   sync.Mutex
	usbSyncLastErr string
)

// SyncUSBPassthroughDriversLogged runs the sync and logs a failure once.
func SyncUSBPassthroughDriversLogged() {
	if !IncusInstalled() {
		return
	}
	msg := ""
	if err := SyncUSBPassthroughDrivers(); err != nil {
		msg = err.Error()
	}
	usbSyncLogMu.Lock()
	defer usbSyncLogMu.Unlock()
	if msg != "" && msg != usbSyncLastErr {
		log.Printf("[usb] host drivers of passed-through devices: %s", msg)
	}
	usbSyncLastErr = msg
}

// StartUSBPassthroughSync also catches VMs changed outside the edit dialog
// (restored, pushed from another server, incus command line).
func StartUSBPassthroughSync() {
	usbSyncOnce.Do(func() {
		go func() {
			time.Sleep(time.Minute)
			for {
				SyncUSBPassthroughDriversLogged()
				time.Sleep(5 * time.Minute)
			}
		}()
	})
}
