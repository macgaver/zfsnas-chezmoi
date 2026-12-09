package system

import (
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// A failed power-off must not stop the portal: it retries until the power-off
// starts, and only then stops the portal.
func TestUPSPowerOffRetriesAndKeepsPortalUntilItWorks(t *testing.T) {
	origShutdown, origRetry, origStop := upsHostShutdown, upsShutdownRetry, upsStopPortal
	defer func() { upsHostShutdown, upsShutdownRetry, upsStopPortal = origShutdown, origRetry, origStop }()

	calls, stopped := 0, 0
	upsHostShutdown = func() error {
		calls++
		if stopped != 0 {
			t.Fatal("portal stopped before the power-off started")
		}
		if calls < 3 {
			return errors.New("Interactive authentication required.")
		}
		return nil
	}
	upsShutdownRetry = time.Millisecond
	upsStopPortal = func() { stopped++ }

	if !upsPowerOffHost("ups0", func() bool { return false }) {
		t.Fatal("upsPowerOffHost reported a cancel while power stayed off")
	}

	if calls != 3 {
		t.Fatalf("power-off attempts = %d, want 3", calls)
	}
	if stopped != 1 {
		t.Fatalf("portal stopped %d times, want 1", stopped)
	}
}

// The portal runs as an unprivileged user: a power-off command run without
// sudo is refused by the OS. That left a host and its VMs running on battery
// after the UPS watcher had stopped the portal.
func TestUPSShutdownGoesThroughSudo(t *testing.T) {
	src, err := os.ReadFile("ups.go")
	if err != nil {
		t.Fatal(err)
	}
	bare := regexp.MustCompile(`exec\.Command\("(/s?bin/|/usr/s?bin/)?(shutdown|poweroff|halt|systemctl)"`)
	if m := bare.Find(src); m != nil {
		t.Fatalf("ups.go runs a power command without sudo: %s", m)
	}
}

// Power back means no shutdown, even with the charge still under the threshold.
func TestUPSPowerBackCancelsShutdown(t *testing.T) {
	origShutdown, origRetry, origStop := upsHostShutdown, upsShutdownRetry, upsStopPortal
	defer func() { upsHostShutdown, upsShutdownRetry, upsStopPortal = origShutdown, origRetry, origStop }()
	upsShutdownRetry = time.Millisecond
	upsStopPortal = func() { t.Fatal("portal stopped although power came back") }

	// Power is back before the first attempt.
	upsHostShutdown = func() error { t.Fatal("power-off run although power is back"); return nil }
	if upsPowerOffHost("ups0", func() bool { return true }) {
		t.Fatal("want a cancel when power is already back")
	}

	// The power-off keeps failing, then power comes back: retries stop.
	calls, checks := 0, 0
	upsHostShutdown = func() error { calls++; return errors.New("refused") }
	back := func() bool { checks++; return checks > 2 }
	if upsPowerOffHost("ups0", back) {
		t.Fatal("want a cancel once power is back")
	}
	if calls != 2 {
		t.Fatalf("power-off attempts = %d, want 2", calls)
	}
}

// What the NUT statuses mean for the shutdown watcher.
func TestUPSOnBattery(t *testing.T) {
	for _, tc := range []struct {
		status string
		want   bool
	}{
		{"OB DISCHRG", true},
		{"OB DISCHRG LB", true},
		{"OL CHRG LB", false}, // power back, battery still nearly empty
		{"OL CHRG", false},
		{"OL", false},
		{"OL FSD LB", false},
	} {
		s := &UPSStatus{OnLine: strings.Contains(tc.status, "OL"), OnBattery: strings.Contains(tc.status, "OB")}
		if got := upsOnBattery(s); got != tc.want {
			t.Errorf("%q: on battery = %v, want %v", tc.status, got, tc.want)
		}
	}
	if upsOnBattery(nil) {
		t.Error("an unread UPS must not count as on battery")
	}
}
