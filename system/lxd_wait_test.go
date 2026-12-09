package system

import (
	"testing"
	"time"
)

// Incus slower to start than the probe must not switch VMs & Containers off:
// the wait keeps probing, backing off up to a minute, until Incus answers.
func TestWaitIncusAccessibleRetriesUntilIncusAnswers(t *testing.T) {
	origProbe, origSleep := incusReadyProbe, incusRetrySleep
	defer func() { incusReadyProbe, incusRetrySleep = origProbe, origSleep }()

	probes := 0
	incusReadyProbe = func() bool { probes++; return probes == 7 }
	var sleeps []time.Duration
	incusRetrySleep = func(d time.Duration) { sleeps = append(sleeps, d) }
	warned := 0

	if got := WaitIncusAccessible(func() { warned++ }); got != 7 {
		t.Fatalf("attempts = %d, want 7", got)
	}
	if warned != 1 {
		t.Fatalf("first-failure warning ran %d times, want 1", warned)
	}
	want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, time.Minute, time.Minute}
	if len(sleeps) != len(want) {
		t.Fatalf("sleeps = %v, want %v", sleeps, want)
	}
	for i := range want {
		if sleeps[i] != want[i] {
			t.Fatalf("sleeps = %v, want %v", sleeps, want)
		}
	}
}

func TestWaitIncusAccessibleFirstTry(t *testing.T) {
	origProbe, origSleep := incusReadyProbe, incusRetrySleep
	defer func() { incusReadyProbe, incusRetrySleep = origProbe, origSleep }()
	incusReadyProbe = func() bool { return true }
	incusRetrySleep = func(time.Duration) { t.Fatal("slept although Incus answered") }
	if got := WaitIncusAccessible(func() { t.Fatal("warned although Incus answered") }); got != 1 {
		t.Fatalf("attempts = %d, want 1", got)
	}
}
