package durable

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSettingsRecovery(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	put := func(path, s string) { t.Helper(); os.WriteFile(path, []byte(s), 0640) }
	want := func(step, s string, lastStart bool) {
		t.Helper()
		b, err := LoadJSON(p, lastStart)
		live, _ := os.ReadFile(p)
		if err != nil || string(b) != s || string(live) != s {
			t.Fatalf("%s: got %q %v, live %q, want %q", step, b, err, live, s)
		}
	}
	if _, err := LoadJSON(p, true); !os.IsNotExist(err) {
		t.Fatalf("new install: %v", err)
	}
	if err := SaveJSON(p, []byte(`{"v":1}`), 0640); err != nil {
		t.Fatal(err)
	}
	KeepStartCopies(dir, "config.json", "absent.json")
	SaveJSON(p, []byte(`{"v":2}`), 0640)
	for _, bad := range []string{"", "\x00\x00", `{"v":`} {
		put(p, bad)
		want("damaged", `{"v":2}`, true)
	}
	if b, _ := os.ReadFile(p + ".damaged"); string(b) != `{"v":` {
		t.Fatalf("damaged content not kept: %q", b)
	}
	os.Remove(p)
	want("missing", `{"v":2}`, true)

	put(p, "")
	put(p+".old", "")
	if b, err := LoadJSON(p, false); err != nil || len(b) != 0 {
		t.Fatalf("user list taken from the last start: %q %v", b, err)
	}
	want("last start", `{"v":1}`, true)

	put(p, `{"v":3}`) // edited by hand
	KeepStartCopies(dir, "config.json")
	put(p, "")
	want("hand edit kept", `{"v":3}`, false)

	if err := RemoveJSON(p); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadJSON(p, true); !os.IsNotExist(err) {
		t.Fatal("a file removed on purpose came back")
	}
	if !IsCopy("users.json.old") || !IsCopy("a.json.last-start") || IsCopy("config.json") {
		t.Fatal("IsCopy")
	}
}
