// handlers/sshkeys.go
// Settings → Security → "SSH key of this server": show / download /
// regenerate the portal's own SSH key, copy it to a remote server with a
// one-time password, and test a replication target. Admin only.
package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"

	"zfsnas/internal/audit"
	"zfsnas/internal/config"
	"zfsnas/system"
)

// HandleSSHIdentity returns the server's public key (created if missing).
func HandleSSHIdentity(w http.ResponseWriter, r *http.Request) {
	id, err := system.GetSSHIdentity()
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	jsonOK(w, map[string]interface{}{
		"identity":         id,
		"one_liner":        system.SSHAuthorizeOneLiner(id.PublicKey),
		"sshpass":          system.SshpassAvailable(),
		"appliance":        system.ApplianceMode(),
		"affected_targets": sshKeyTargets(),
	})
}

// HandleSSHIdentityPub downloads the public key.
func HandleSSHIdentityPub(w http.ResponseWriter, r *http.Request) {
	id, err := system.GetSSHIdentity()
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	name := safeName(id.Host)
	if name == "" {
		name = "znas"
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`-znas.pub"`)
	w.Write([]byte(id.PublicKey + "\n")) //nolint:errcheck
}

// sshKeyTargets lists what logs in with this server's key, so the admin
// knows what to re-authorize after a regenerate.
func sshKeyTargets() []string {
	cfg, err := config.LoadAppConfig()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, l := range cfg.InterLink {
		name := l.Hostname
		if name == "" {
			name = l.URL
		}
		k := "InterLink " + name
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	for _, t := range cfg.Replication {
		u := t.RemoteUser
		if u == "" {
			u = "root"
		}
		k := "Replication to " + u + "@" + t.RemoteHost
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// HandleSSHIdentityRegenerate replaces the key pair (old one kept as .bak).
func HandleSSHIdentityRegenerate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !req.Confirm {
		jsonErr(w, http.StatusBadRequest, "confirmation required")
		return
	}
	sess := MustSession(r)
	id, backup, err := system.RegenerateSSHIdentity()
	if err != nil {
		audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: "ssh-key-regenerate", Result: audit.ResultError, Details: err.Error()})
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: "ssh-key-regenerate", Result: audit.ResultOK,
		Details: "new key " + id.Fingerprint})
	jsonOK(w, map[string]interface{}{"identity": id, "backup": backup, "one_liner": system.SSHAuthorizeOneLiner(id.PublicKey)})
}

// HandleSSHHostKeys scans a server's host keys and compares them with the
// pinned ones.
func HandleSSHHostKeys(w http.ResponseWriter, r *http.Request) {
	var t system.SSHTarget
	if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
		jsonErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := t.Normalize(); err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	keys, status, err := system.SSHHostKeyStatus(t)
	if err != nil {
		jsonErr(w, http.StatusBadGateway, err.Error())
		return
	}
	jsonOK(w, map[string]interface{}{"keys": keys, "status": status, "target": t})
}

// HandleSSHAuthorize copies the server's key to a remote with a one-time
// password. The password is neither stored nor logged.
func HandleSSHAuthorize(w http.ResponseWriter, r *http.Request) {
	var req struct {
		system.SSHTarget
		Password       string   `json:"password"`
		Fingerprints   []string `json:"fingerprints"`
		ReplaceHostKey bool     `json:"replace_host_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	sess := MustSession(r)
	t := req.SSHTarget
	res, err := system.AuthorizeSSHKey(t, req.Password, req.Fingerprints, req.ReplaceHostKey)
	req.Password = ""
	_ = t.Normalize()
	target := t.User + "@" + t.Host
	if err != nil {
		code := "error"
		switch {
		case errors.Is(err, system.ErrSshpassMissing):
			code = "sshpass_missing"
		case errors.Is(err, system.ErrPasswordLoginOff):
			code = "password_login_off"
		case errors.Is(err, system.ErrWrongPassword):
			code = "wrong_password"
		case errors.Is(err, system.ErrHostKeyChanged):
			code = "host_key_changed"
		case errors.Is(err, system.ErrHostKeyNotConfirmed):
			code = "host_key_not_confirmed"
		}
		audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: "ssh-key-authorize", Target: target,
			Result: audit.ResultError, Details: err.Error()})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error(), "code": code}) //nolint:errcheck
		return
	}
	details := "key added"
	if !res.Added {
		details = "key was already authorized"
	}
	if res.HostKeyStatus == system.HostKeyMismatch {
		details += "; new host key accepted"
	}
	audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: "ssh-key-authorize", Target: target,
		Result: audit.ResultOK, Details: details})
	jsonOK(w, res)
}

// HandleSSHTest runs the replication-target checklist.
func HandleSSHTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		system.SSHTarget
		Dataset string `json:"dataset"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	checks, err := system.TestSSHTarget(req.SSHTarget, req.Dataset)
	if err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ok := true
	for _, c := range checks {
		if c.Status == "fail" {
			ok = false
		}
	}
	jsonOK(w, map[string]interface{}{"checks": checks, "ok": ok})
}

// HandleSSHInstallSshpass installs sshpass (hosts; the appliance ships it).
func HandleSSHInstallSshpass(w http.ResponseWriter, r *http.Request) {
	if system.SshpassAvailable() {
		jsonOK(w, map[string]string{"message": "sshpass is already installed"})
		return
	}
	out, err := system.AptInstall(nil, "sshpass")
	sess := MustSession(r)
	if err != nil {
		audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: audit.ActionInstallPrereqs, Result: audit.ResultError, Details: "sshpass"})
		jsonErr(w, http.StatusInternalServerError, strings.TrimSpace(string(out)))
		return
	}
	system.ForgetBinaryPresence("sshpass")
	audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: audit.ActionInstallPrereqs, Result: audit.ResultOK, Details: "installed: sshpass"})
	jsonOK(w, map[string]string{"message": "sshpass installed"})
}
