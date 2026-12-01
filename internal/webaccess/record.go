package webaccess

import (
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Raw is one line of the nginx access log (log_format znas, escape=json:
// every value is a string).
type Raw struct {
	T    string `json:"t"`
	H    string `json:"h"`
	SN   string `json:"sn"`
	IP   string `json:"ip"`
	Peer string `json:"peer"`
	M    string `json:"m"`
	U    string `json:"u"`
	S    string `json:"s"`
	In   string `json:"in"`
	Out  string `json:"out"`
	RT   string `json:"rt"`
	URT  string `json:"urt"`
	US   string `json:"us"`
	TLS  string `json:"tls"`
	UA   string `json:"ua"`
	Ref  string `json:"ref"`
	User string `json:"user"`
	D    string `json:"d"`
}

// Event is one request, parsed and enriched: what the access report stores
// (short JSON keys: millions of lines).
type Event struct {
	Time     time.Time `json:"t"`
	Host     string    `json:"h"`            // web address id ("-" = unknown name)
	Name     string    `json:"n,omitempty"`  // name the visitor asked for
	IP       string    `json:"ip"`           // real visitor address
	Method   string    `json:"m,omitempty"`  //
	Path     string    `json:"u,omitempty"`  // without query string unless kept
	Status   int       `json:"s"`            //
	In       int64     `json:"in,omitempty"` // request bytes
	Out      int64     `json:"o,omitempty"`  // response bytes
	Dur      float64   `json:"rt,omitempty"` // seconds
	TLS      string    `json:"tls,omitempty"`
	UA       string    `json:"ua,omitempty"`
	Referer  string    `json:"ref,omitempty"`
	User     string    `json:"usr,omitempty"` // proxy user (tried, on a 401)
	Decision string    `json:"d,omitempty"`   // allowed | group | banned | reputation | unknown_host | acme | redirect | …

	// Enrichment.
	CC       string   `json:"cc,omitempty"`
	Country  string   `json:"co,omitempty"`
	City     string   `json:"ci,omitempty"`
	Lat      float64  `json:"la,omitempty"`
	Lon      float64  `json:"lo,omitempty"`
	ASN      uint     `json:"as,omitempty"`
	Org      string   `json:"org,omitempty"`
	Net      string   `json:"net,omitempty"` // NetISP | NetMobile | NetHosting | NetTor
	Device   string   `json:"dev,omitempty"`
	OS       string   `json:"os,omitempty"`
	Software string   `json:"sw,omitempty"`
	Kind     string   `json:"k,omitempty"`   // browser | app | bot | script | unknown
	Lists    []string `json:"rep,omitempty"` // reputation lists the address is on
	Label    string   `json:"lbl,omitempty"` // "Mom's phone": a known visitor
	Local    bool     `json:"loc,omitempty"` // from the home network
}

// Blocked reports whether the proxy refused the request itself (not the app).
func (e *Event) Blocked() bool {
	switch e.Decision {
	case "group", "group_deny", "banned", "reputation", "not_cloudflare":
		return true
	}
	return false
}

// Client is the visitor's software, from the enriched fields.
func (e *Event) Client() Client {
	return Client{Device: e.Device, OS: e.OS, Software: e.Software, Kind: e.Kind}
}

const maxField = 2048 // a log line is data from the internet: bound every field

func clip(s string) string {
	if len(s) > maxField {
		return s[:maxField]
	}
	return s
}

// ParseLine reads one access-log line. Malformed lines are an error (the
// ingester counts and skips them).
func ParseLine(line []byte) (Event, error) {
	var r Raw
	if len(line) > 64*1024 {
		return Event{}, errors.New("line too long")
	}
	if err := json.Unmarshal(line, &r); err != nil {
		return Event{}, err
	}
	sec, err := strconv.ParseFloat(r.T, 64)
	if err != nil || sec <= 0 {
		return Event{}, errors.New("bad time")
	}
	ip, err := netip.ParseAddr(r.IP)
	if err != nil {
		return Event{}, errors.New("bad address")
	}
	status, _ := strconv.Atoi(r.S)
	in, _ := strconv.ParseInt(r.In, 10, 64)
	out, _ := strconv.ParseInt(r.Out, 10, 64)
	dur, _ := strconv.ParseFloat(r.RT, 64)
	whole, frac := math.Modf(sec)
	e := Event{
		Time:     time.Unix(int64(whole), int64(frac*1e9)).UTC(),
		Host:     clip(r.H),
		Name:     strings.ToLower(clip(r.SN)),
		IP:       ip.Unmap().String(),
		Method:   clip(r.M),
		Path:     clip(r.U),
		Status:   status,
		In:       in,
		Out:      out,
		Dur:      dur,
		TLS:      clip(r.TLS),
		UA:       clip(r.UA),
		Referer:  clip(r.Ref),
		User:     clip(r.User),
		Decision: clip(r.D),
	}
	if e.Host == "" {
		e.Host = "-"
	}
	return e, nil
}

// GeoInfo is what Enrich needs from a location database.
type GeoInfo struct {
	CC, Country, City string
	Lat, Lon          float64
	ASN               uint
	Org               string
}

// Enricher adds who/where/what to an event. Every source is optional.
type Enricher struct {
	Geo    func(netip.Addr) GeoInfo
	Lists  func(netip.Addr) []string // reputation lists ("tor-exit", "firehol-level1"…)
	Labels func(netip.Addr) string   // known visitors
	Local  func(netip.Addr) bool     // home networks
	uaMemo map[string]Client
}

// Enrich fills the enrichment fields in place.
func (en *Enricher) Enrich(e *Event) {
	a, err := netip.ParseAddr(e.IP)
	if err != nil {
		return
	}
	if en.Local != nil {
		e.Local = en.Local(a)
	}
	if en.Geo != nil && !e.Local {
		g := en.Geo(a)
		e.CC, e.Country, e.City, e.Lat, e.Lon, e.ASN, e.Org = g.CC, g.Country, g.City, g.Lat, g.Lon, g.ASN, g.Org
	}
	if en.Lists != nil && !e.Local {
		e.Lists = en.Lists(a)
	}
	tor := false
	for _, l := range e.Lists {
		if l == "tor-exit" {
			tor = true
		}
	}
	if !e.Local {
		e.Net = ClassifyNetwork(e.ASN, e.Org, tor)
	}
	if en.Labels != nil {
		e.Label = en.Labels(a)
	}
	// User-Agents repeat a lot: memoise (bounded).
	if en.uaMemo == nil || len(en.uaMemo) > 5000 {
		en.uaMemo = map[string]Client{}
	}
	c, ok := en.uaMemo[e.UA]
	if !ok {
		c = ClassifyUA(e.UA)
		en.uaMemo[e.UA] = c
	}
	e.Device, e.OS, e.Software, e.Kind = c.Device, c.OS, c.Software, c.Kind
}

// PlainHTTP: the request came over plain HTTP (port 80): no TLS.
func (e *Event) PlainHTTP() bool { return e.TLS == "" }

// MatchProto: proto "https" or "http" keeps only that protocol; anything
// else keeps all.
func (e *Event) MatchProto(proto string) bool {
	switch proto {
	case "https":
		return !e.PlainHTTP()
	case "http":
		return e.PlainHTTP()
	}
	return true
}
