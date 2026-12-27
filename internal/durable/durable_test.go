package durable

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestWriteFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.json")
	for _, s := range []string{"first, longer content", "second"} {
		if err := WriteFile(p, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(p); string(b) != s {
			t.Fatalf("got %q", b)
		}
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	link := filepath.Join(dir, "link")
	os.Symlink(p, link)
	if err := WriteFile(link, []byte("through"), 0600); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("symlink replaced")
	}
	if b, _ := os.ReadFile(p); string(b) != "through" {
		t.Fatalf("target not written: %q", b)
	}
	if WriteFile(filepath.Join(dir, "missing", "x"), nil, 0600) == nil {
		t.Fatal("no error for a missing directory")
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = WriteFile(p, []byte("same"), 0600) }()
	}
	wg.Wait()
	if e, _ := os.ReadDir(dir); len(e) != 2 {
		t.Fatalf("leftover files: %v", e)
	}
}
