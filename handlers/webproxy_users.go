package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gorilla/mux"

	"zfsnas/internal/audit"
	"zfsnas/internal/webproxy"
	"zfsnas/system"
)

// Proxy users (Basic Auth): independent of portal users. The password hash
// never leaves the server.

type wpUserBody struct {
	Username string   `json:"username"`
	Label    string   `json:"label"`
	Enabled  *bool    `json:"enabled"`
	Hosts    []string `json:"hosts"`
	Password string   `json:"password,omitempty"` // write-only; required for a new user
	// Require2FA: the login page asks for a code (set up at the next login).
	Require2FA *bool `json:"require_2fa"`
}

func wpCheckPassword(p string) error {
	if utf8.RuneCountInString(p) < 12 {
		return fmt.Errorf("the password needs at least 12 characters")
	}
	if strings.ContainsAny(p, "\r\n") {
		return fmt.Errorf("the password cannot contain line breaks")
	}
	return nil
}

// HandleWebProxySaveUser — POST /api/webproxy/users (create or update by username)
func HandleWebProxySaveUser(w http.ResponseWriter, r *http.Request) {
	var b wpUserBody
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		jsonErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	b.Username = strings.ToLower(strings.TrimSpace(b.Username))
	var hash string
	if b.Password != "" {
		if err := wpCheckPassword(b.Password); err != nil {
			wpErr(w, webproxy.ValidationErrors{{Path: "password", Message: err.Error()}})
			return
		}
		var err error
		if hash, err = webproxy.HashPassword(b.Password); err != nil {
			jsonErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	_, err := wpMutate(r, "user", func(c *webproxy.Config) (string, error) {
		for i := range c.Users {
			u := &c.Users[i]
			if u.Username != b.Username {
				continue
			}
			u.Label = strings.TrimSpace(b.Label)
			if b.Enabled != nil {
				u.Enabled = *b.Enabled
			}
			if b.Hosts != nil {
				u.Hosts = b.Hosts
			}
			if b.Require2FA != nil {
				u.Require2FA = *b.Require2FA
			}
			if hash != "" {
				u.Hash, u.PasswordChangedAt = hash, time.Now()
				return "changed password of proxy user " + u.Username, nil
			}
			return "updated proxy user " + u.Username, nil
		}
		if hash == "" {
			return "", webproxy.ValidationErrors{{Path: "password", Message: "set a password for the new user"}}
		}
		enabled := true
		if b.Enabled != nil {
			enabled = *b.Enabled
		}
		if b.Hosts == nil {
			b.Hosts = []string{}
		}
		now := time.Now()
		c.Users = append(c.Users, webproxy.User{Username: b.Username, Label: strings.TrimSpace(b.Label), Hash: hash,
			Enabled: enabled, Hosts: b.Hosts, CreatedAt: now, PasswordChangedAt: now, Require2FA: b.Require2FA != nil && *b.Require2FA})
		return "added proxy user " + b.Username, nil
	})
	if err != nil {
		wpErr(w, err)
		return
	}
	j := wpApplyJob("Proxy user " + b.Username)
	jsonOK(w, map[string]string{"job_id": j.ID})
}

// HandleWebProxyDeleteUser — DELETE /api/webproxy/users/{name}
func HandleWebProxyDeleteUser(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]
	_, err := wpMutate(r, "user", func(c *webproxy.Config) (string, error) {
		out := c.Users[:0]
		found := false
		for _, u := range c.Users {
			if u.Username == name {
				found = true
				continue
			}
			out = append(out, u)
		}
		if !found {
			return "", fmt.Errorf("no proxy user %q", name)
		}
		c.Users = out
		return "deleted proxy user " + name, nil
	})
	if err != nil {
		wpErr(w, err)
		return
	}
	system.WebProxyDropTOTP(wpConfig, name)
	system.WebProxyEndUserSessions(wpConfig, name)
	j := wpApplyJob("Removing proxy user " + name)
	jsonOK(w, map[string]string{"job_id": j.ID})
}

// HandleWebProxyReset2FA — POST /api/webproxy/users/{name}/reset-2fa
// (lost phone): forgets the user's 2FA; the next login sets it up again.
// The user is signed out everywhere.
func HandleWebProxyReset2FA(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]
	if err := system.WebProxyResetTOTP(wpConfig, name); err != nil {
		jsonErr(w, http.StatusNotFound, err.Error())
		return
	}
	sess := MustSession(r)
	audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: "webproxy_reset_2fa", Target: "proxy user " + name, Result: audit.ResultOK})
	jsonOK(w, map[string]bool{"reset": true})
}

// HandleWebProxyLogins — GET /api/webproxy/logins?days=7&limit=200: the
// login page's sign-in attempts, newest first.
func HandleWebProxyLogins(w http.ResponseWriter, r *http.Request) {
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days <= 0 || days > 90 {
		days = 7
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	jsonOK(w, map[string]any{
		"events":   system.WebProxyLoginEvents(wpConfig, days, limit, time.Now()),
		"sessions": system.WebProxySessionCount(wpConfig),
	})
}

// HandleWebProxyRights — PUT /api/webproxy/rights {"anna": ["photos","files"], …}
// The rights matrix: replaces each listed user's address list at once.
func HandleWebProxyRights(w http.ResponseWriter, r *http.Request) {
	var b map[string][]string
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		jsonErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	_, err := wpMutate(r, "rights", func(c *webproxy.Config) (string, error) {
		n := 0
		for i := range c.Users {
			if hosts, ok := b[c.Users[i].Username]; ok {
				if hosts == nil {
					hosts = []string{}
				}
				c.Users[i].Hosts = hosts
				n++
			}
		}
		return fmt.Sprintf("updated access rights of %d proxy users", n), nil
	})
	if err != nil {
		wpErr(w, err)
		return
	}
	j := wpApplyJob("Access rights")
	jsonOK(w, map[string]string{"job_id": j.ID})
}

func registerWebProxyUsers(r *mux.Router, admin func(http.HandlerFunc) http.Handler) {
	r.Handle("/api/webproxy/users", admin(HandleWebProxySaveUser)).Methods("POST")
	r.Handle("/api/webproxy/users/{name}", admin(HandleWebProxyDeleteUser)).Methods("DELETE")
	r.Handle("/api/webproxy/rights", admin(HandleWebProxyRights)).Methods("PUT")
	r.Handle("/api/webproxy/users/{name}/reset-2fa", admin(HandleWebProxyReset2FA)).Methods("POST")
}
