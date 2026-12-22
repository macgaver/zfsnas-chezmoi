package system

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The suricata package's logrotate rule (it signals the disabled distro
// service) is set aside once with dpkg-divert, and never again after that.
func TestSDNDivertDistroSuricataLogrotate(t *testing.T) {
	rec, dir := sdnTestEnv(t)
	oldA, oldB := sdnDistroSuricataLogrotate, sdnDistroSuricataDiverted
	sdnDistroSuricataLogrotate = filepath.Join(dir, "suricata")
	sdnDistroSuricataDiverted = filepath.Join(dir, "suricata.disabled")
	t.Cleanup(func() { sdnDistroSuricataLogrotate, sdnDistroSuricataDiverted = oldA, oldB })
	divert := func() int {
		n := 0
		for _, c := range rec.cmds {
			if strings.HasPrefix(c, "dpkg-divert ") {
				n++
			}
		}
		return n
	}

	sdnDivertDistroSuricataLogrotate()
	if divert() != 0 {
		t.Fatal("no package rule: nothing to set aside")
	}

	_ = os.WriteFile(sdnDistroSuricataLogrotate, []byte("rule"), 0644)
	sdnDivertDistroSuricataLogrotate()
	want := "dpkg-divert --local --rename --divert " + sdnDistroSuricataDiverted + " --add " + sdnDistroSuricataLogrotate
	if divert() != 1 || !strings.Contains(strings.Join(rec.cmds, "\n"), want) {
		t.Fatalf("want one %q, got:\n%s", want, strings.Join(rec.cmds, "\n"))
	}

	// Already aside (dpkg-divert renamed it): no second call.
	_ = os.Rename(sdnDistroSuricataLogrotate, sdnDistroSuricataDiverted)
	sdnDivertDistroSuricataLogrotate()
	if divert() != 1 {
		t.Fatal("an already diverted rule must not be diverted again")
	}
}
