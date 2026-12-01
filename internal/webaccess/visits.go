package webaccess

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"time"
)

// VisitGap: requests from the same visitor further apart than this start a
// new visit.
const VisitGap = 30 * time.Minute

// Visit is "who": one visitor's requests close together in time.
type Visit struct {
	ID      string    `json:"id"`
	Start   time.Time `json:"start"`
	End     time.Time `json:"end"`
	IP      string    `json:"ip"`
	User    string    `json:"user,omitempty"`
	Hosts   []string  `json:"hosts"`
	Req     int64     `json:"req"`
	In      int64     `json:"in"`
	Out     int64     `json:"out"`
	Errors  int64     `json:"err,omitempty"`     // 4xx/5xx from the app or the proxy
	Failed  int64     `json:"failed,omitempty"`  // 401: failed logins
	Blocked int64     `json:"blocked,omitempty"` // refused by the proxy
	HTTP    int64     `json:"http,omitempty"`    // requests over plain HTTP (port 80); the rest over HTTPS
	CC      string    `json:"cc,omitempty"`
	Country string    `json:"country,omitempty"`
	City    string    `json:"city,omitempty"`
	Lat     float64   `json:"lat,omitempty"`
	Lon     float64   `json:"lon,omitempty"`
	ASN     uint      `json:"asn,omitempty"`
	Org     string    `json:"org,omitempty"`
	Net     string    `json:"net,omitempty"`
	Device  string    `json:"device,omitempty"` // "iPhone · Immich app"
	Kind    string    `json:"kind,omitempty"`
	Label   string    `json:"label,omitempty"`
	Local   bool      `json:"local,omitempty"`
	Lists   []string  `json:"rep,omitempty"`
}

// visitKey: same address, same software. The proxy user is an attribute
// of the visit (the last one that signed in), not part of its identity: a
// failed login and the session that follows are one visit.
func visitKey(e *Event) string { return e.IP + "\x00" + e.UA }

// Visits groups events into visits. Not safe for concurrent use.
type Visits struct {
	open map[string]*Visit
}

func NewVisits() *Visits { return &Visits{open: map[string]*Visit{}} }

// Add counts an event. It returns the visit the event closed (the same
// visitor came back after a gap), if any.
func (vs *Visits) Add(e *Event) (closed *Visit) {
	k := visitKey(e)
	v := vs.open[k]
	if v != nil && e.Time.Sub(v.End) > VisitGap {
		closed, v = v, nil
		delete(vs.open, k)
	}
	if v == nil {
		sum := sha256.Sum256([]byte(k + e.Time.Format(time.RFC3339Nano)))
		v = &Visit{ID: hex.EncodeToString(sum[:8]), Start: e.Time, IP: e.IP, CC: e.CC, Country: e.Country, City: e.City,
			Lat: e.Lat, Lon: e.Lon, ASN: e.ASN, Org: e.Org, Net: e.Net, Device: e.Client().Label(), Kind: e.Kind,
			Label: e.Label, Local: e.Local, Lists: e.Lists}
		vs.open[k] = v
	}
	if e.Time.After(v.End) {
		v.End = e.Time
	}
	// Fill in what the first request did not know yet (location database
	// downloaded mid-visit, reputation lists refreshed…).
	if v.CC == "" && e.CC != "" {
		v.CC, v.Country, v.City, v.Lat, v.Lon = e.CC, e.Country, e.City, e.Lat, e.Lon
	}
	if v.ASN == 0 && e.ASN != 0 {
		v.ASN, v.Org, v.Net = e.ASN, e.Org, e.Net
	}
	if len(v.Lists) == 0 && len(e.Lists) > 0 {
		v.Lists = e.Lists
	}
	if e.Status != 401 && e.User != "" {
		v.User = e.User
	}
	if !containsStr(v.Hosts, e.Host) {
		v.Hosts = append(v.Hosts, e.Host)
	}
	v.Req++
	if e.PlainHTTP() {
		v.HTTP++
	}
	v.In += e.In
	v.Out += e.Out
	if e.Status >= 400 {
		v.Errors++
	}
	if e.Status == 401 && e.User != "" { // a prompt without credentials is not a failed login
		v.Failed++
	}
	if e.Blocked() {
		v.Blocked++
	}
	return closed
}

// Sweep closes visits idle for longer than the gap.
func (vs *Visits) Sweep(now time.Time) []*Visit {
	var out []*Visit
	for k, v := range vs.open {
		if now.Sub(v.End) > VisitGap {
			out = append(out, v)
			delete(vs.open, k)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start.Before(out[j].Start) })
	return out
}

// Open is a copy of the visits still going on, newest first.
func (vs *Visits) Open() []Visit {
	out := make([]Visit, 0, len(vs.open))
	for _, v := range vs.open {
		cp := *v
		cp.Hosts = append([]string(nil), v.Hosts...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].End.After(out[j].End) })
	return out
}

func containsStr(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// Snapshot returns the open visits keyed for Restore (persisted across
// restarts so a portal upgrade does not lose the visits going on).
func (vs *Visits) Snapshot() map[string]Visit {
	out := make(map[string]Visit, len(vs.open))
	for k, v := range vs.open {
		out[k] = *v
	}
	return out
}

// Restore puts back visits from Snapshot (existing keys win).
func (vs *Visits) Restore(m map[string]Visit) {
	for k, v := range m {
		if _, ok := vs.open[k]; ok {
			continue
		}
		v := v
		vs.open[k] = &v
	}
}
