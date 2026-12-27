package config

import (
	"os"
	"path/filepath"
	"testing"
)

// A power cut could leave settings files empty (before 6.12.27).
func TestEmptyFilesAfterPowerCut(t *testing.T) {
	old := configDir
	configDir = t.TempDir()
	t.Cleanup(func() { configDir = old })
	for _, content := range []string{"", "\x00\x00\x00\x00", "\n"} {
		os.WriteFile(filepath.Join(configDir, "config.json"), []byte(content), 0640)
		cfg, err := LoadAppConfig()
		if err != nil || cfg.Port != 8443 {
			t.Fatalf("%q: %v %v", content, cfg, err)
		}
	}
	// Damaged but not empty: never replaced by defaults.
	os.WriteFile(filepath.Join(configDir, "config.json"), []byte(`{"port": 84`), 0640)
	if _, err := LoadAppConfig(); err == nil {
		t.Fatal("damaged config.json accepted")
	}
	// An emptied user list must not reopen the first-run setup page.
	os.WriteFile(filepath.Join(configDir, "users.json"), nil, 0640)
	if _, err := LoadUsers(); err == nil {
		t.Fatal("empty users.json read as no users")
	}
}

func TestSettingsComeBackFromCopy(t *testing.T) {
	old := configDir
	configDir = t.TempDir()
	t.Cleanup(func() { configDir = old })
	cfg, _ := LoadAppConfig()
	cfg.Port = 9443
	if err := SaveAppConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if err := SaveUsers([]User{{ID: "1", Username: "admin1"}}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"config.json", "users.json"} {
		p := filepath.Join(configDir, f)
		for _, damage := range []func(){
			func() { os.WriteFile(p, nil, 0640) },
			func() { os.WriteFile(p, []byte("{\"x"), 0640) },
			func() { os.Remove(p) },
		} {
			damage()
			c, err := LoadAppConfig()
			if err != nil || c.Port != 9443 {
				t.Fatalf("%s: config %v", f, err)
			}
			u, err := LoadUsers()
			if err != nil || len(u) != 1 || u[0].Username != "admin1" {
				t.Fatalf("%s: users %v %v", f, u, err)
			}
		}
	}
}
