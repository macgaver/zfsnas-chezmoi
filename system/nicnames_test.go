package system

import (
	"reflect"
	"strings"
	"testing"
)

func TestNICPinsRoundTrip(t *testing.T) {
	pins := []NICPin{
		{MAC: "f4:e9:d4:99:41:a0", Name: "enp5s0f0"},
		{MAC: "00:11:22:33:44:55", DevPort: "1", Name: "enp1s0f1"},
	}
	out := renderNICPins(append([]NICPin{}, pins...))
	for _, want := range []string{
		`DRIVERS=="?*"`, // never a VLAN, bridge or bond sharing the MAC
		`ATTR{address}=="f4:e9:d4:99:41:a0", NAME="enp5s0f0"`,
		`ATTR{address}=="00:11:22:33:44:55", ATTR{dev_port}=="1", NAME="enp1s0f1"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in\n%s", want, out)
		}
	}
	got := parseNICPins(out)
	if len(got) != 2 || got[0].Name != "enp1s0f1" || got[0].DevPort != "1" || got[1].MAC != "f4:e9:d4:99:41:a0" {
		t.Fatalf("parsed %+v", got)
	}
}

func withFakeNICs(t *testing.T, nics []NICInfo, file *string) {
	oldList, oldWrite := listNICsRaw, writeNICPinsFile
	listNICsRaw = func() ([]NICInfo, error) { return append([]NICInfo{}, nics...), nil }
	oldBoot := refreshBootImage
	writeNICPinsFile = func(c string) error { *file = c; return nil }
	refreshBootImage = func() {}
	t.Cleanup(func() { listNICsRaw, writeNICPinsFile, refreshBootImage = oldList, oldWrite, oldBoot })
}

func TestAnnotateNICs(t *testing.T) {
	nics := []NICInfo{
		{Name: "enp5s0f0", MAC: "aa:00:00:00:00:01", DevPort: "0"},
		{Name: "enp7s0", MAC: "aa:00:00:00:00:02", DevPort: "0"},
		{Name: "enp9s0", MAC: "aa:00:00:00:00:03", DevPort: "0", Note: "no fixed hardware MAC address"},
	}
	pins := []NICPin{
		{MAC: "aa:00:00:00:00:01", Name: "enp5s0f0"},
		{MAC: "aa:00:00:00:00:02", Name: "enp2s0"}, // renamed since: pinned under another name
		{MAC: "bb:00:00:00:00:09", Name: "old0"},   // card no longer here
	}
	n, p, unpinned := annotateNICs(nics, pins)
	if !n[0].Pinned || n[1].Pinned || n[1].PinName != "enp2s0" || n[0].DevPort != "" {
		t.Fatalf("nics %+v", n)
	}
	if !p[0].Present || !p[1].Present || p[2].Present {
		t.Fatalf("pins %+v", p)
	}
	if unpinned != 1 { // enp7s0; the card without a fixed MAC is not counted
		t.Fatalf("unpinned %d", unpinned)
	}
}

func TestPinAndUnpinNICNames(t *testing.T) {
	var file string
	withFakeNICs(t, []NICInfo{
		{Name: "enp5s0f0", MAC: "aa:00:00:00:00:01"},
		{Name: "enp5s0f1", MAC: "aa:00:00:00:00:02"},
		{Name: "wlx0", MAC: "aa:00:00:00:00:03", Note: "no fixed hardware MAC address"},
	}, &file)
	oldRead := readNICPinsFn
	readNICPinsFn = func() []NICPin { return parseNICPins(file) }
	t.Cleanup(func() { readNICPinsFn = oldRead })

	if n, err := PinNICNames(nil); err != nil || n != 2 {
		t.Fatalf("pin all: %d %v", n, err)
	}
	if got := parseNICPins(file); len(got) != 2 {
		t.Fatalf("file %s", file)
	}
	if n, _ := PinNICNames(nil); n != 0 {
		t.Fatalf("second pin all changed %d", n)
	}
	if _, err := PinNICNames([]string{"wlx0"}); err == nil {
		t.Fatal("a card without a fixed MAC must be refused")
	}
	if n, err := UnpinNICNames([]string{"AA:00:00:00:00:02"}); err != nil || n != 1 {
		t.Fatalf("unpin: %d %v", n, err)
	}
	if got := parseNICPins(file); !reflect.DeepEqual(got, []NICPin{{MAC: "aa:00:00:00:00:01", Name: "enp5s0f0"}}) {
		t.Fatalf("after unpin %+v", got)
	}
}
