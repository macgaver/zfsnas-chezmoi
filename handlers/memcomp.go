package handlers

// HTTP surface for memory compression (zram-tools).
//
// Three endpoints, all admin-only:
//   GET  /api/memcomp/status              live status + config
//   PUT  /api/memcomp/config              apply (enable / disable / reconfigure)
//   POST /api/memcomp/install-prereqs     async install via WebSocket stream
//   GET  /api/memcomp/overflow-pools      pools for the overflow volume
//   POST /api/memcomp/writeback-now       move pages to the overflow volume now

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"zfsnas/internal/audit"
	"zfsnas/internal/config"
	"zfsnas/internal/scheduler"
	"zfsnas/system"
)

// HandleMemCompStatus returns the current zram-tools state and live counters.
// GET /api/memcomp/status
func HandleMemCompStatus(appCfg *config.AppConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := system.GetMemCompStatus()
		if ov := st.Overflow; ov != nil && ov.Pool != "" {
			if names := memOverflowReplicatedBy(appCfg, ov.Pool); len(names) > 0 {
				ov.Warnings = append(ov.Warnings, fmt.Sprintf(
					"Recursive replication of the pool root (%s) also copies the overflow volume: swap pages, worthless after a reboot.",
					strings.Join(names, ", ")))
			}
		}
		jsonOK(w, st)
	}
}

// memOverflowReplicatedBy names the recursive replication jobs whose source
// is the pool root: zfs send -R and syncoid --recursive cannot leave one
// child out, so they copy the overflow volume too.
func memOverflowReplicatedBy(appCfg *config.AppConfig, pool string) []string {
	var names []string
	for _, t := range appCfg.Replication {
		if t.Recursive && t.SourceDataset == pool {
			names = append(names, "replication task "+t.SourceDataset+" → "+t.RemoteDataset)
		}
	}
	if policies, err := scheduler.LoadPolicies(); err == nil {
		for _, p := range policies {
			if p.Dataset != pool || !p.Enabled {
				continue
			}
			if (p.ReplicationEnabled && p.ReplicationRecursive) || (p.LocalReplEnabled && p.LocalReplRecursive) {
				names = append(names, "snapshot schedule on "+p.Dataset)
			}
		}
	}
	return names
}

// HandleMemCompConfig applies a new configuration. The request body is the
// MemCompConfig struct in system/memcomp.go.
//
// Three response shapes:
//   - 200 + status snapshot — applied live (Outcome.Status="applied").
//   - 200 + outcome JSON    — saved for next reboot (Outcome.Status="deferred",
//     requested by the UI with Mode="defer").
//   - 409 + outcome JSON    — needs_decision: too much data is currently
//     held in zram to safely shrink it now. The body
//     carries OrigDataBytes/HeadroomBytes so the UI
//     can show the user the breakdown and offer the
//     "wait & retry" or "apply on next reboot" paths.
//
// Hard errors (validation, systemctl) still return 500/400 with {error: …}.
// PUT /api/memcomp/config
func HandleMemCompConfig(w http.ResponseWriter, r *http.Request) {
	var cfg system.MemCompConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		jsonErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	sess := MustSession(r)
	prev := system.GetMemCompStatus()

	outcome, err := system.ApplyMemCompConfig(cfg)
	if err != nil {
		audit.Log(audit.Entry{
			User: sess.Username, Role: sess.Role,
			Action: audit.ActionMemCompConfig, Result: audit.ResultError,
			Details: err.Error(),
		})
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	if outcome.Status == "needs_decision" {
		// 409 Conflict — the UI shows its 3-button modal and re-calls this
		// endpoint with Mode="defer" or after the user has freed memory.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(outcome)
		return
	}

	// Pick the right audit action so the audit log differentiates between
	// "first turn-on", "shut off", and "tweak in place" — and tag deferred
	// applies so an admin grepping the log can see why a host's live state
	// disagrees with its on-disk config until the next reboot.
	action := audit.ActionMemCompConfig
	switch {
	case cfg.Enabled && !prev.Enabled:
		action = audit.ActionMemCompEnable
	case !cfg.Enabled && prev.Enabled:
		action = audit.ActionMemCompDisable
	}
	details := fmt.Sprintf("enabled=%v percent_ram=%d algorithm=%s mode=%s",
		cfg.Enabled, cfg.PercentRAM, cfg.Algorithm, outcome.Status)
	if ov := cfg.Overflow; ov != nil {
		if ov.Enabled {
			details += fmt.Sprintf(" overflow=%s interval_min=%d daily_limit_mb=%d", ov.Pool, ov.IntervalMin, ov.DailyLimitMB)
		} else {
			details += " overflow=off"
		}
	}
	audit.Log(audit.Entry{
		User: sess.Username, Role: sess.Role,
		Action: action, Result: audit.ResultOK,
		Details: details,
	})

	if outcome.Status == "deferred" {
		jsonOK(w, outcome)
		return
	}
	jsonOK(w, system.GetMemCompStatus())
}

// HandleMemCompInstallPrereqs upgrades to a WebSocket and streams `apt-get
// install -y zram-tools` output, mirroring the pattern in HandleInstallPrereqs.
// POST /api/memcomp/install-prereqs
func HandleMemCompInstallPrereqs(w http.ResponseWriter, r *http.Request) {
	conn, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	send := func(line string) {
		conn.WriteMessage(1, mustJSON(map[string]interface{}{"line": line})) //nolint:errcheck
	}
	done := func(success bool, msg string) {
		conn.WriteMessage(1, mustJSON(map[string]interface{}{ //nolint:errcheck
			"done": true, "success": success, "message": msg,
		}))
	}

	sess := MustSession(r)
	send("Running: sudo apt-get install -y zram-tools")
	send("─────────────────────────────────────────")

	// Serialise against other apt operations using the existing mutex.
	aptInstallMu.Lock()
	defer aptInstallMu.Unlock()

	if err := system.InstallMemCompPrereqs(send); err != nil {
		send("Error: " + err.Error())
		audit.Log(audit.Entry{
			User: sess.Username, Role: sess.Role,
			Action: audit.ActionMemCompInstall, Result: audit.ResultError,
			Details: err.Error(),
		})
		done(false, err.Error())
		return
	}
	send("─────────────────────────────────────────")
	send("Installation completed successfully.")
	audit.Log(audit.Entry{
		User: sess.Username, Role: sess.Role,
		Action: audit.ActionMemCompInstall, Result: audit.ResultOK,
		Details: "installed: zram-tools",
	})
	done(true, "zram-tools installed")
}

// HandleMemCompOverflowPools lists the pools the overflow volume can go on.
// The volume is as large as zram itself, so the caller passes the share of
// RAM it is about to apply.
// GET /api/memcomp/overflow-pools?percent=25
func HandleMemCompOverflowPools(w http.ResponseWriter, r *http.Request) {
	pct, err := strconv.Atoi(r.URL.Query().Get("percent"))
	if err != nil || pct < 5 || pct > 75 {
		jsonErr(w, http.StatusBadRequest, "percent must be between 5 and 75")
		return
	}
	pools, err := system.MemOverflowPools(pct)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	jsonOK(w, pools)
}

// HandleMemCompWritebackNow moves compressed pages to the overflow volume
// now instead of at the next scheduled run.
// POST /api/memcomp/writeback-now
func HandleMemCompWritebackNow(w http.ResponseWriter, r *http.Request) {
	written, skip, err := system.RunMemCompWriteback(true)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	sess := MustSession(r)
	audit.Log(audit.Entry{
		User: sess.Username, Role: sess.Role,
		Action: audit.ActionMemCompConfig, Result: audit.ResultOK,
		Target: "overflow", Details: fmt.Sprintf("moved pages now: %d bytes %s", written, skip),
	})
	jsonOK(w, map[string]interface{}{"written_bytes": written, "skip": skip, "status": system.GetMemCompStatus()})
}
