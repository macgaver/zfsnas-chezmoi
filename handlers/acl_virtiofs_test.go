package handlers

import (
	"os"
	"path/filepath"
	"testing"
)

// Only a folder is a VirtIO-FS share: not an image file, not a path gone
// with its dataset (.3 NVMEPool: deleted tutorial-lab images flagged the
// pool root).
func TestVirtiofsFolder(t *testing.T) {
	dir := t.TempDir()
	img := filepath.Join(dir, "data2.img")
	_ = os.WriteFile(img, []byte("x"), 0644)
	share := filepath.Join(dir, "share")
	_ = os.Mkdir(share, 0755)
	cases := map[string]bool{
		share:                              true,
		img:                                false,
		filepath.Join(dir, "gone/b1.img"):  false,
		filepath.Join(dir, "gone-folder/"): false,
	}
	for p, want := range cases {
		if got := virtiofsFolder(p); got != want {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
	// Unreadable: counted, so a real share is not missed.
	old := aclStat
	aclStat = func(string) (os.FileInfo, error) { return nil, os.ErrPermission }
	defer func() { aclStat = old }()
	if !virtiofsFolder("/srv/private") {
		t.Error("an unreadable path must count")
	}
}
