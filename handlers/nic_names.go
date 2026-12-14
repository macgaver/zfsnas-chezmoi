package handlers

// Settings > General > Network Interface Names: pin each network card's name
// to its hardware MAC so adding or removing a PCI device cannot rename it
// (see system/nicnames.go).

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"

	"zfsnas/internal/audit"
	"zfsnas/internal/config"
	"zfsnas/system"
)

type nicNamesResponse struct {
	system.NICNamesStatus
	ReminderOff bool `json:"reminder_off"`
}

// HandleNICNames: GET /api/settings/nic-names
func HandleNICNames(appCfg *config.AppConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { writeNICNames(w, appCfg) }
}

func writeNICNames(w http.ResponseWriter, appCfg *config.AppConfig) {
	st, err := system.NICNamesState()
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	jsonOK(w, nicNamesResponse{NICNamesStatus: st, ReminderOff: appCfg.NICPinReminderOff})
}

// HandlePinNICNames: POST /api/settings/nic-names/pin {"names": [...]}
// (empty = every card that can be pinned).
func HandlePinNICNames(appCfg *config.AppConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Names []string `json:"names"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		sess := MustSession(r)
		n, err := system.PinNICNames(req.Names)
		target := "all"
		if len(req.Names) > 0 {
			target = strings.Join(req.Names, ", ")
		}
		if err != nil {
			audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: audit.ActionNICNamesChange,
				Target: target, Result: audit.ResultError, Details: err.Error()})
			jsonErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if n > 0 {
			audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: audit.ActionNICNamesChange,
				Target: target, Result: audit.ResultOK, Details: fmt.Sprintf("pinned %d interface name(s)", n)})
		}
		invalidateLiveAlerts()
		writeNICNames(w, appCfg)
	}
}

// HandleUnpinNICNames: POST /api/settings/nic-names/unpin {"macs": [...]}
func HandleUnpinNICNames(appCfg *config.AppConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MACs []string `json:"macs"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.MACs) == 0 {
			jsonErr(w, http.StatusBadRequest, "macs is required")
			return
		}
		sess := MustSession(r)
		n, err := system.UnpinNICNames(req.MACs)
		if err != nil {
			audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: audit.ActionNICNamesChange,
				Target: strings.Join(req.MACs, ", "), Result: audit.ResultError, Details: err.Error()})
			jsonErr(w, http.StatusBadRequest, err.Error())
			return
		}
		audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: audit.ActionNICNamesChange,
			Target: strings.Join(req.MACs, ", "), Result: audit.ResultOK, Details: fmt.Sprintf("unpinned %d interface name(s)", n)})
		invalidateLiveAlerts()
		writeNICNames(w, appCfg)
	}
}

// HandleNICNamesBootImage: POST /api/settings/nic-names/boot-image — retry
// the boot image refresh after a failure.
func HandleNICNamesBootImage(appCfg *config.AppConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		system.RetryBootImage()
		writeNICNames(w, appCfg)
	}
}

// HandleNICPinReminder: PUT /api/settings/nic-names/reminder {"off": true}
func HandleNICPinReminder(appCfg *config.AppConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Off bool `json:"off"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			jsonErr(w, http.StatusBadRequest, "invalid request body")
			return
		}
		appCfg.NICPinReminderOff = req.Off
		if err := config.SaveAppConfig(appCfg); err != nil {
			jsonErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		invalidateLiveAlerts()
		jsonOK(w, map[string]bool{"reminder_off": req.Off})
	}
}

// nicPinLiveAlert: a yellow reminder while cards can still be renamed by a
// PCI change, until they are pinned or the admin turns the reminder off.
func nicPinLiveAlert(appCfg *config.AppConfig, hostname string) []LiveAlert {
	if appCfg.NICPinReminderOff {
		return nil
	}
	st, err := system.NICNamesState()
	if err != nil || st.Unpinned == 0 || !st.Persisted {
		return nil
	}
	var names []string
	for _, n := range st.NICs {
		if !n.Pinned && n.Note == "" {
			names = append(names, n.Name)
		}
	}
	return []LiveAlert{{
		ID: "nic-names-unpinned", Severity: "warn",
		Label:   "Network interface names not pinned",
		Message: strings.Join(names, ", ") + " can be renamed when a PCI device is added or removed. Pin them in Settings > General > Network Interface Names",
		Page:    "settings", System: hostname,
	}}
}

// AutoPinNICNamesOnFirstRun pins every card on a fresh install (no portal
// user yet: a new host, or the appliance's first boot), so the names the
// admin is about to configure bridges and VLANs on are stable from day one.
func AutoPinNICNamesOnFirstRun() {
	n, err := system.PinNICNames(nil)
	if err != nil {
		log.Printf("[nic-names] first-run pin: %v", err)
		return
	}
	if n > 0 {
		log.Printf("[nic-names] first run: pinned %d network interface name(s) to their hardware MAC", n)
	}
}
