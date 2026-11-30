package system

import "testing"

func TestCloneVolumeName(t *testing.T) {
	cases := []struct{ src, dst, vol, want string }{
		{"vece-1", "vece-2", "vece-1-data1", "vece-2-data1"},
		{"vm1", "vm1-clone", "shared-disk", "vm1-clone-shared-disk"},
	}
	for _, c := range cases {
		if got := cloneVolumeName(c.src, c.dst, c.vol); got != c.want {
			t.Errorf("cloneVolumeName(%q,%q,%q)=%q want %q", c.src, c.dst, c.vol, got, c.want)
		}
	}
}
