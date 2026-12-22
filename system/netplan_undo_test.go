package system

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Issue #215: unplugged ports listed in netplan made every migration fail.
func TestMigrationUnpluggedPorts(t *testing.T) {
	snap := []liveDeviceSnapshot{
		{Name: "enp1s0", IPv4: "10.0.0.2/24", Gateway: "10.0.0.1", DNS: []string{"10.0.0.1"}},
		{Name: "enp2s0", DNS: []string{"127.0.0.53"}},
		{Name: "enp3s0", IPv4: "10.0.1.2/24", IsDHCP: true, DNS: []string{"127.0.0.53"}},
	}
	if got := strings.Join(devicesWithIPv4(snap), ","); got != "enp1s0,enp3s0" {
		t.Fatalf("verified devices: %s", got)
	}
	out := renderInterfacesFile(snap)
	for _, want := range []string{"\nauto enp1s0\n", "\nauto enp3s0\n", "\niface enp2s0 inet dhcp\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "\nauto enp2s0") {
		t.Errorf("an unplugged port must not be waited for at boot:\n%s", out)
	}
	if got := strings.Join(collectAllDNS(snap), ","); got != "10.0.0.1" {
		t.Errorf("dns %s", got)
	}
	if got := strings.Join(collectAllDNS(snap[1:2]), ","); got != "127.0.0.53" {
		t.Errorf("the stub is kept when nothing else is known, got %s", got)
	}
}

// The file ifupdown installs configures nothing: it must not count as "both in
// use" and take the Migrate button away.
func TestIfupdownConfigured(t *testing.T) {
	dir := t.TempDir()
	check := func(name string, file, nics bool) {
		t.Helper()
		if f, n := ifupdownConfigured(dir); f != file || n != nics {
			t.Errorf("%s: file=%v nics=%v", name, f, n)
		}
	}
	check("none", false, false)
	_ = os.WriteFile(filepath.Join(dir, "interfaces"), []byte("# x\nsource /etc/network/interfaces.d/*\nauto lo\niface lo inet loopback\n"), 0o644)
	check("package default", true, false)
	_ = os.Mkdir(filepath.Join(dir, "interfaces.d"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "interfaces.d", "lan"), []byte("auto enp1s0\niface enp1s0 inet dhcp\n"), 0o644)
	check("port in interfaces.d", true, true)
}

func TestAptErrorLine(t *testing.T) {
	out := "Reading package lists...\nErr:1 http://example.com\nE: Failed to fetch " + strings.Repeat("x", 500) + "\nE: Unable to fetch some archives\n"
	if got := aptErrorLine(out, errors.New("exit status 100")); !strings.HasPrefix(got, "Failed to fetch x") || len(got) > 170 {
		t.Errorf("got %q", got)
	}
	if got := aptErrorLine("", errors.New("exit status 100")); got != "exit status 100" {
		t.Errorf("got %q", got)
	}
}

func TestFirstIPv4CIDR(t *testing.T) {
	for in, want := range map[string]string{
		"null\n": "", "": "",
		"- 10.0.0.2/24\n": "10.0.0.2/24",
		"- \"2001:db8::2/64\"\n- \"10.0.0.2/24\"\n":      "10.0.0.2/24",
		"- 10.0.0.3/24:\n    lifetime: 0\n- 10.0.0.4/24": "10.0.0.3/24",
	} {
		if got := firstIPv4CIDR(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}
