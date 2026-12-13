package handlers

// Push InterLink jobs on the shared job board (system/jobboard.go), so a push
// stays visible in every session's activity bar — including after the user
// switches to another InterLink server and back — instead of living only in
// the tab that started it.

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"zfsnas/internal/pushinterlink"
	"zfsnas/system"

	"github.com/gorilla/mux"
)

func init() {
	system.RegisterJobProvider("push-interlink", func() []system.JobSummary {
		out := []system.JobSummary{}
		for _, j := range pushinterlink.Default.List() {
			p := pushJobProgress(j, time.Now())
			out = append(out, system.JobSummary{
				// Job ids already carry the "push-" prefix the activity bar uses.
				Key: j.ID, ID: j.ID, Kind: "push",
				Label:       pushJobLabel(j),
				Status:      pushBoardStatus(j.State),
				Progress:    p.Progress,
				StartedAt:   j.StartedAt,
				ProgressURL: "/api/push-interlink/jobs/" + j.ID + "/progress",
				CancelURL:   "/api/push-interlink/cancel/" + j.ID,
				BytesDone:   j.BytesSent,
				BytesTotal:  j.TotalBytes,
				// The transfer runs on the server that holds the job.
				LocalOnly: true,
			})
		}
		return out
	})
}

func pushJobLabel(j pushinterlink.Job) string {
	if strings.HasPrefix(j.SnapshotName, "vm:") {
		return "VM Push: " + strings.TrimPrefix(j.SnapshotName, "vm:") + " → " + j.RemoteServer + ":" + j.DestDataset
	}
	return "Push: " + j.SnapshotName + " → " + j.RemoteServer + ":" + j.DestDataset
}

// pushBoardStatus maps a push state to the job-board vocabulary.
func pushBoardStatus(s pushinterlink.State) string {
	switch s {
	case pushinterlink.StatePending:
		return "queued"
	case pushinterlink.StateCancelled:
		return "canceled"
	default:
		return string(s) // running | done | error
	}
}

type pushProgress struct {
	Status     string   `json:"status"`
	Progress   float64  `json:"progress"`
	Lines      []string `json:"lines"`
	Error      string   `json:"error,omitempty"`
	ETASeconds *float64 `json:"eta_seconds,omitempty"`
	BytesDone  int64    `json:"bytes_done,omitempty"`
	BytesTotal int64    `json:"bytes_total,omitempty"`
}

// pushJobProgress renders a push job in the shape the activity bar's generic
// poller reads: status, 0-100 progress, a one-line summary and an ETA.
func pushJobProgress(j pushinterlink.Job, now time.Time) pushProgress {
	p := pushProgress{Status: pushBoardStatus(j.State), Error: j.ErrorMsg,
		BytesDone: j.BytesSent, BytesTotal: j.TotalBytes, Lines: []string{}}
	elapsed := now.Sub(j.StartedAt).Seconds()
	switch {
	case j.TotalBytes > 1024:
		p.Progress = float64(j.BytesSent) / float64(j.TotalBytes) * 100
		line := fmtBytesIEC(uint64(j.BytesSent)) + " of " + fmtBytesIEC(uint64(j.TotalBytes))
		if elapsed > 1 && j.BytesSent > 0 {
			rate := float64(j.BytesSent) / elapsed
			line += " · " + fmtBytesIEC(uint64(rate)) + "/s"
			if left := j.TotalBytes - j.BytesSent; left > 0 {
				eta := float64(left) / rate
				p.ETASeconds = &eta
			}
		}
		p.Lines = append(p.Lines, line)
	case j.Percent > 0:
		p.Progress = float64(j.Percent)
		p.Lines = append(p.Lines, fmt.Sprintf("%d%%", j.Percent))
	}
	if p.Progress > 100 {
		p.Progress = 100
	}
	return p
}

// HandlePushInterlinkJobProgress — GET /api/push-interlink/jobs/{id}/progress
func HandlePushInterlinkJobProgress(w http.ResponseWriter, r *http.Request) {
	j, ok := pushinterlink.Default.Get(mux.Vars(r)["id"])
	if !ok {
		jsonErr(w, http.StatusNotFound, "job not found")
		return
	}
	jsonOK(w, pushJobProgress(j, time.Now()))
}
