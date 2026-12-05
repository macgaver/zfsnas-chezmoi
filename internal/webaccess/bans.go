package webaccess

import (
	"time"
)

// Automatic blocking (fail2ban-like). Within BanWindow, on one web address,
// an address collecting BanFailedLogins failed logins (401) or BanErrors
// refused/not-found answers (401/403/404) is banned: BanFirst, doubling on
// each repeat, at most BanMax. Home-network addresses are never banned.
// These are the defaults; Web Proxy settings can change them (BanRules).
const (
	BanWindow       = 10 * time.Minute
	BanFailedLogins = 10
	BanErrors       = 50
	BanFirst        = time.Hour
	BanMax          = 7 * 24 * time.Hour
	// BanForever is how long "until lifted by hand" lasts (about a year).
	BanForever = 52 * 7 * 24 * time.Hour
)

// BanRules are the thresholds and durations of automatic blocking.
type BanRules struct {
	Logins     int           // failed logins within BanWindow
	Errors     int           // refused or missing pages within BanWindow
	First      time.Duration // first block; BanForever = until lifted by hand
	Max        time.Duration // longest block when doubling
	NoDoubling bool          // every block lasts First
}

// DefaultBanRules are the rules when nothing is set.
func DefaultBanRules() BanRules {
	return BanRules{Logins: BanFailedLogins, Errors: BanErrors, First: BanFirst, Max: BanMax}
}

// Duration of the n-th block under these rules.
func (r BanRules) Duration(n int) time.Duration {
	d := r.First
	if d <= 0 {
		d = BanFirst
	}
	if d >= BanForever {
		return BanForever
	}
	max := r.Max
	if max < d {
		max = d
	}
	if r.NoDoubling {
		return d
	}
	for i := 1; i < n && d < max; i++ {
		d *= 2
	}
	if d > max {
		d = max
	}
	return d
}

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

// BanDuration for the n-th ban under the default rules.
func BanDuration(n int) time.Duration { return DefaultBanRules().Duration(n) }

type banWindow struct {
	start          time.Time
	failed, errors int
}

// BanWatch counts failures per (address, web address) in fixed windows.
type BanWatch struct {
	win map[string]*banWindow
}

func NewBanWatch() *BanWatch { return &BanWatch{win: map[string]*banWindow{}} }

// Observe is ObserveWith the default rules.
func (b *BanWatch) Observe(e *Event) (ban bool, reason string) {
	return b.ObserveWith(e, DefaultBanRules())
}

// ObserveWith counts an event and reports whether it crosses a threshold of
// r, with the reason. Callers then record the Ban (with its doubling) and
// apply it.
func (b *BanWatch) ObserveWith(e *Event, r BanRules) (ban bool, reason string) {
	if r.Logins <= 0 {
		r.Logins = BanFailedLogins
	}
	if r.Errors <= 0 {
		r.Errors = BanErrors
	}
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
	case w.failed >= r.Logins:
		delete(b.win, k)
		return true, "repeated failed logins"
	case w.errors >= r.Errors:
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
