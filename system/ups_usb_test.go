package system

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetectUSBUPS(t *testing.T) {
	root := t.TempDir()
	put := func(p, s string) {
		t.Helper()
		p = filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(p), 0755)
		if err := os.WriteFile(p, []byte(s), 0644); err != nil {
			t.Fatal(err)
		}
	}
	dev := func(port, vid, pid, product, desc string) {
		d := "sys/bus/usb/devices/" + port
		put(d+"/idVendor", vid+"\n")
		put(d+"/idProduct", pid+"\n")
		put(d+"/product", product+"\n")
		if desc != "" {
			put(d+"/"+port+":1.0/0003:0001.0001/report_descriptor", desc)
		}
	}
	dev("1-1", "ffff", "0001", "Some UPS", "\x05\x84\x09\x04\xa1\x01")     // unknown to NUT, says it is a UPS
	dev("1-2", "0665", "5161", "USB to Serial", "\x06\x00\xff\x09\x01")    // only NUT's list knows it
	dev("1-3", "ffff", "0002", "Keyboard", "\x05\x01\x09\x06\xa1\x01")     // not a UPS
	dev("1-4", "ffff", "0003", "UPS for a VM", "\x05\x84\x09\x04\xa1\x01") // skipped
	put("sys/bus/usb/devices/1-1/manufacturer", "Some\n")
	put("sys/bus/usb/devices/1-2/manufacturer", "Maker\n")
	put("usr/lib/udev/rules.d/62-nut-usbups.rules", "# ATTR{idVendor}==\"ffff\", ATTR{idProduct}==\"0002\"\n"+
		`ATTR{idVendor}=="0665", ATTR{idProduct}=="5161", MODE="664", GROUP="nut"`+"\n")
	got := detectUSBUPS(root, []string{"ffff:0003"})
	if len(got) != 2 || got[0] != (USBUPS{"ffff:0001", "Some UPS"}) || got[1] != (USBUPS{"0665:5161", "Maker USB to Serial"}) {
		t.Fatalf("got %+v", got)
	}
}
