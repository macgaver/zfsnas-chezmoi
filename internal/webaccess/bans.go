package webaccess

import (
	"time"
)

// Automatic blocking (fail2ban-like). Within BanWindow, on one web address,
// an address collecting BanFailedLogins failed logins (401) or BanErrors
// refused/not-found answers (401/403/404) is banned: BanFirst, doubling on
// each repeat, at most BanMax. Home-network addresses are never banned.
const (
	BanWindow       = 10 * time.Minute
	BanFailedLogins = 10
	BanErrors       = 50
	BanFirst        = time.Hour
	BanMax          = 7 * 24 * time.Hour
)

// Ban is one blocked address.
type Ban struct {
	IP     string    `json:"ip"`
	Until  time.Time `json:"until"`
	Count  int       `json:"count"` // how many times it was banned (drives the doubling)
	Reason string    `json:"reason"`
	Host   string    `json:"host,omitempty"`
	At     time.Time `json:"at"`
	Manual bool      `json:"manual,omitempty"`
}

// BanDuration for the n-th ban.
func BanDuration(n int) time.Duration {
	d := BanFirst
	for i := 1; i < n && d < BanMax; i++ {
		d *= 2
	}
	if d > BanMax {
		d = BanMax
	}
	return d
}

type banWindow struct {
	start          time.Time
	failed, errors int
}

// BanWatch counts failures per (address, web address) in fixed windows.
type BanWatch struct {
	win map[string]*banWindow
}

func NewBanWatch() *BanWatch { return &BanWatch{win: map[string]*banWindow{}} }

// Observe counts an event and reports whether it crosses a threshold, with
// the reason. Callers then record the Ban (with its doubling) and apply it.
func (b *BanWatch) Observe(e *Event) (ban bool, reason string) {
	if e.Local || e.Decision == "banned" {
		return false, ""
	}
	// A 401 with no credentials is just the login prompt (browsers also
	// fetch /favicon.ico without them on every page): only a 401 where a
	// user name was sent is a failed login.
	isFail := e.Status == 401 && e.User != ""
	isErr := isFail || e.Status == 403 || e.Status == 404
	if !isErr {
		return false, ""
	}
	k := e.IP + "\x00" + e.Host
	w := b.win[k]
	if w == nil || e.Time.Sub(w.start) > BanWindow {
		w = &banWindow{start: e.Time}
		b.win[k] = w
	}
	if isFail {
		w.failed++
	}
	w.errors++
	switch {
	case w.failed >= BanFailedLogins:
		delete(b.win, k)
		return true, "repeated failed logins"
	case w.errors >= BanErrors:
		delete(b.win, k)
		return true, "probing (many refused or missing pages)"
	}
	return false, ""
}

// Prune forgets windows older than BanWindow (bounded memory).
func (b *BanWatch) Prune(now time.Time) {
	for k, w := range b.win {
		if now.Sub(w.start) > BanWindow {
			delete(b.win, k)
		}
	}
}
