package alerts

import "testing"

func TestMinWPTargetDownMinutes(t *testing.T) {
	cfg := &AlertConfig{}
	if on, _ := MinWPTargetDownMinutes(cfg); on {
		t.Fatal("no target enabled: off")
	}
	cfg.Email.Enabled = true
	cfg.Email.Events.WPTargetDown = true
	if on, m := MinWPTargetDownMinutes(cfg); !on || m != 5 {
		t.Fatalf("unset: want 5, got %v %d", on, m)
	}
	cfg.Email.Events.WPTargetDownMinutes = 20
	cfg.Ntfy.Enabled = true
	cfg.Ntfy.Events.WPTargetDown = true
	cfg.Ntfy.Events.WPTargetDownMinutes = 10
	if _, m := MinWPTargetDownMinutes(cfg); m != 10 {
		t.Fatalf("shortest of 20 and 10: got %d", m)
	}
	cfg.Ntfy.Events.WPTargetDown = false // unsubscribed targets do not count
	if _, m := MinWPTargetDownMinutes(cfg); m != 20 {
		t.Fatalf("want 20, got %d", m)
	}
	cfg.Email.Events.WPTargetDownMinutes = 99999
	if _, m := MinWPTargetDownMinutes(cfg); m != 5 {
		t.Fatalf("out of range: want 5, got %d", m)
	}
	if defaultEventConfig().WPTargetDownMinutes != 5 {
		t.Fatal("default must be 5")
	}
}
