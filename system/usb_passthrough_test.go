package system

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

const usbTestInstances = `[
 {"type":"virtual-machine","expanded_devices":{"bt":{"type":"usb","vendorid":"8087","productid":"0026"},"root":{"type":"disk"}}},
 {"type":"virtual-machine","expanded_devices":{"z":{"type":"usb","vendorid":"10C4","productid":"EA60"},"b":{"type":"usb","vendorid":"8087","productid":"0026"}}},
 {"type":"virtual-machine","expanded_devices":{"v":{"type":"usb","vendorid":"1234"},"x":{"type":"usb","vendorid":"12\"4","productid":"0001"}}},
 {"type":"container","expanded_devices":{"s":{"type":"usb","vendorid":"0403","productid":"6001"}}}]`

func TestVMUSBIDs(t *testing.T) {
	got, err := vmUSBIDs([]byte(usbTestInstances))
	if want := []string{"10c4:ea60", "8087:0026"}; err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v %v, want %v", got, err, want)
	}
	if _, err := vmUSBIDs([]byte("Error: busy")); err == nil {
		t.Fatal("bad answer accepted as an empty list")
	}
}

func TestUSBBlocksRoundTrip(t *testing.T) {
	ids := []string{"10c4:ea60", "8087:0026"}
	out := renderUSBBlocks(ids)
	if got := parseUSBBlocks(out); !reflect.DeepEqual(got, ids) {
		t.Fatalf("parsed %v from\n%s", got, out)
	}
	for _, want := range []string{`ATTR{bInterfaceClass}!="03|08|09"`, `RUN:="/usr/bin/true"`} {
		if strings.Count(out, want) != 2 {
			t.Fatalf("want %s on each rule:\n%s", want, out)
		}
	}
	if strings.Contains(out, "MODALIAS") { // udev refuses the assignment
		t.Fatal("MODALIAS cannot be set by a rule")
	}
	if len(parseNICPins(out)) != 0 || renderUSBBlocks(nil) != "" {
		t.Fatal("USB rules mixed up with interface names")
	}
}

func TestSyncUSBPassthroughDrivers(t *testing.T) {
	var file string
	withFakeNICs(t, []NICInfo{{Name: "enp5s0", MAC: "aa:00:00:00:00:01"}}, &file)
	oldRead, oldBlocks, oldList := readNICPinsFn, readUSBBlocks, listInstancesForUSB
	readNICPinsFn = func() []NICPin { return parseNICPins(file) }
	readUSBBlocks = func() ([]string, error) { return parseUSBBlocks(file), nil }
	t.Cleanup(func() { readNICPinsFn, readUSBBlocks, listInstancesForUSB = oldRead, oldBlocks, oldList })
	answer, answerErr := usbTestInstances, error(nil)
	listInstancesForUSB = func() ([]byte, error) { return []byte(answer), answerErr }
	check := func(step string, pins, usb int) {
		t.Helper()
		if p, u := len(parseNICPins(file)), len(parseUSBBlocks(file)); p != pins || u != usb {
			t.Fatalf("%s: %d pins %d usb, want %d and %d\n%s", step, p, u, pins, usb, file)
		}
	}
	sync := func() {
		t.Helper()
		if err := SyncUSBPassthroughDrivers(); err != nil {
			t.Fatal(err)
		}
	}
	sync()
	check("usb first", 0, 2)
	if _, err := PinNICNames(nil); err != nil {
		t.Fatal(err)
	}
	check("pin keeps usb", 1, 2)
	if _, err := UnpinNICNames(nil); err != nil {
		t.Fatal(err)
	}
	check("unpin keeps usb", 0, 2)
	PinNICNames(nil) //nolint:errcheck

	answerErr = errors.New("incus is down")
	if SyncUSBPassthroughDrivers() == nil {
		t.Fatal("no error when Incus does not answer")
	}
	check("incus down keeps the rules", 1, 2)

	answer, answerErr = "[]", nil
	sync()
	check("device removed", 1, 0)

	writes := 0
	writeNICPinsFile = func(string) error { writes++; return nil }
	sync()
	if writes != 0 {
		t.Fatal("file rewritten without a change")
	}
}
