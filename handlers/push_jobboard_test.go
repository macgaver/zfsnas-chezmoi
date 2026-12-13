package handlers

import (
	"testing"
	"time"

	"zfsnas/internal/pushinterlink"
	"zfsnas/system"
)

func TestPushJobOnJobBoard(t *testing.T) {
	j := pushinterlink.Default.Register("vm:web1", "web1", "peer", "admin", func() {})
	t.Cleanup(func() { pushinterlink.Default.ForceCancel(j.ID) })
	pushinterlink.Default.SetRunning(j.ID, 4<<30)
	pushinterlink.Default.UpdateProgress(j.ID, 1<<30)

	var found *system.JobSummary
	for _, s := range system.AllJobs() {
		if s.Key == j.ID {
			s := s
			found = &s
		}
	}
	if found == nil {
		t.Fatal("running push job is not on the job board")
	}
	if found.Kind != "push" || found.Status != "running" || !found.LocalOnly ||
		found.ProgressURL != "/api/push-interlink/jobs/"+j.ID+"/progress" ||
		found.CancelURL != "/api/push-interlink/cancel/"+j.ID ||
		found.Label != "VM Push: web1 → peer:web1" || found.Progress != 25 {
		t.Errorf("summary: %+v", *found)
	}
}

func TestPushJobProgress(t *testing.T) {
	start := time.Unix(1000, 0)
	p := pushJobProgress(pushinterlink.Job{State: pushinterlink.StateRunning, StartedAt: start,
		BytesSent: 1 << 30, TotalBytes: 4 << 30}, start.Add(10*time.Second))
	if p.Status != "running" || p.Progress != 25 || len(p.Lines) != 1 || p.ETASeconds == nil || *p.ETASeconds != 30 {
		t.Errorf("bytes: %+v eta=%v", p, p.ETASeconds)
	}
	p = pushJobProgress(pushinterlink.Job{State: pushinterlink.StateRunning, StartedAt: start, Percent: 40}, start.Add(time.Second))
	if p.Progress != 40 || p.ETASeconds != nil {
		t.Errorf("percent: %+v", p)
	}
	for st, want := range map[pushinterlink.State]string{
		pushinterlink.StatePending: "queued", pushinterlink.StateDone: "done",
		pushinterlink.StateError: "error", pushinterlink.StateCancelled: "canceled",
	} {
		if got := pushJobProgress(pushinterlink.Job{State: st}, start).Status; got != want {
			t.Errorf("%s → %s, want %s", st, got, want)
		}
	}
}
