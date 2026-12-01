package webaccess

import (
	"sort"
	"strconv"
	"time"
)

// Counters are the numbers kept per hour and per dimension value.
type Counters struct {
	Req     int64 `json:"r"`
	In      int64 `json:"i,omitempty"`
	Out     int64 `json:"o,omitempty"`
	S2      int64 `json:"s2,omitempty"`
	S3      int64 `json:"s3,omitempty"`
	S4      int64 `json:"s4,omitempty"`
	S5      int64 `json:"s5,omitempty"`
	Blocked int64 `json:"b,omitempty"`
	IPs     int   `json:"u,omitempty"` // distinct visitor addresses (hour rows)
	Last    int64 `json:"l,omitempty"` // unix time of the last request (dimension rows)
}

func (c *Counters) add(e *Event) {
	c.Req++
	c.In += e.In
	c.Out += e.Out
	switch {
	case e.Status >= 500:
		c.S5++
	case e.Status >= 400:
		c.S4++
	case e.Status >= 300:
		c.S3++
	case e.Status >= 200:
		c.S2++
	}
	if e.Blocked() {
		c.Blocked++
	}
	if t := e.Time.Unix(); t > c.Last {
		c.Last = t
	}
}

// Dimensions kept per day ("*" = all addresses together).
var Dimensions = []string{"country", "city", "geo", "asn", "device", "software", "user", "path", "ip", "decision", "net"}

// Top-N kept per dimension when a day is written (the long tail is noise).
var dimLimit = map[string]int{"path": 200, "ip": 1000, "city": 500, "geo": 500, "asn": 500}

// DayRollup is one day of summaries for all web addresses (UTC day).
type DayRollup struct {
	Date  string                                     `json:"date"` // 2006-01-02
	Hours map[string]map[string]*Counters            `json:"hours"`
	Dims  map[string]map[string]map[string]*Counters `json:"dims"` // host → dimension → value → counters

	ips map[string]map[string]map[string]bool // host → hour → set of IPs (memory only)
}

// NewDayRollup starts an empty day.
func NewDayRollup(date string) *DayRollup {
	return &DayRollup{Date: date, Hours: map[string]map[string]*Counters{}, Dims: map[string]map[string]map[string]*Counters{}}
}

func dimValue(e *Event, dim string) string {
	switch dim {
	case "country":
		if e.Local {
			return "LAN"
		}
		return e.CC
	case "city":
		if e.City == "" {
			return ""
		}
		return e.City + ", " + e.CC
	case "geo": // map point: "lat,lon|City, CC" (rounded: one dot per city)
		if e.Local || (e.Lat == 0 && e.Lon == 0) {
			return ""
		}
		place := e.City
		if place == "" {
			place = e.Country
		}
		return strconv.FormatFloat(e.Lat, 'f', 2, 64) + "," + strconv.FormatFloat(e.Lon, 'f', 2, 64) + "|" + place + ", " + e.CC
	case "asn":
		if e.ASN == 0 {
			return ""
		}
		return "AS" + strconv.FormatUint(uint64(e.ASN), 10) + " " + e.Org
	case "device":
		return e.Client().Label()
	case "software":
		return e.Software
	case "user":
		if e.Status == 401 {
			return "" // a failed attempt is not that user's visit
		}
		return e.User
	case "path":
		return e.Path
	case "ip":
		return e.IP
	case "decision":
		return e.Decision
	case "net":
		if e.Local {
			return "home"
		}
		return e.Net
	}
	return ""
}

// Add counts one event (its UTC hour must be in this day).
func (d *DayRollup) Add(e *Event) {
	hour := strconv.Itoa(e.Time.UTC().Hour())
	for _, host := range []string{e.Host, "*"} {
		hm := d.Hours[host]
		if hm == nil {
			hm = map[string]*Counters{}
			d.Hours[host] = hm
		}
		c := hm[hour]
		if c == nil {
			c = &Counters{}
			hm[hour] = c
		}
		c.add(e)
		if d.ips == nil {
			d.ips = map[string]map[string]map[string]bool{}
		}
		if d.ips[host] == nil {
			d.ips[host] = map[string]map[string]bool{}
		}
		if d.ips[host][hour] == nil {
			d.ips[host][hour] = map[string]bool{}
		}
		d.ips[host][hour][e.IP] = true
		if n := len(d.ips[host][hour]); n > c.IPs {
			c.IPs = n
		}

		dm := d.Dims[host]
		if dm == nil {
			dm = map[string]map[string]*Counters{}
			d.Dims[host] = dm
		}
		for _, dim := range Dimensions {
			v := dimValue(e, dim)
			if v == "" {
				continue
			}
			vm := dm[dim]
			if vm == nil {
				vm = map[string]*Counters{}
				dm[dim] = vm
			}
			dc := vm[v]
			if dc == nil {
				dc = &Counters{}
				vm[v] = dc
			}
			dc.add(e)
		}
	}
}

// Trim keeps the top values of the long-tail dimensions (call before writing).
func (d *DayRollup) Trim() {
	for _, dm := range d.Dims {
		for dim, limit := range dimLimit {
			vm := dm[dim]
			if len(vm) <= limit {
				continue
			}
			type kv struct {
				k string
				n int64
			}
			all := make([]kv, 0, len(vm))
			for k, c := range vm {
				all = append(all, kv{k, c.Req})
			}
			sort.Slice(all, func(i, j int) bool { return all[i].n > all[j].n || (all[i].n == all[j].n && all[i].k < all[j].k) })
			for _, x := range all[limit:] {
				delete(vm, x.k)
			}
		}
	}
}

// Merge adds another rollup of the same day (restart: today's file + new
// events). Distinct-IP counts take the maximum (an approximation once a
// day was split across restarts).
func (d *DayRollup) Merge(o *DayRollup) {
	for host, hm := range o.Hours {
		if d.Hours[host] == nil {
			d.Hours[host] = map[string]*Counters{}
		}
		for h, c := range hm {
			mergeCounters(d.Hours[host], h, c)
		}
	}
	for host, dm := range o.Dims {
		if d.Dims[host] == nil {
			d.Dims[host] = map[string]map[string]*Counters{}
		}
		for dim, vm := range dm {
			if d.Dims[host][dim] == nil {
				d.Dims[host][dim] = map[string]*Counters{}
			}
			for v, c := range vm {
				mergeCounters(d.Dims[host][dim], v, c)
			}
		}
	}
}

func mergeCounters(m map[string]*Counters, k string, c *Counters) {
	cur := m[k]
	if cur == nil {
		cp := *c
		m[k] = &cp
		return
	}
	cur.Req += c.Req
	cur.In += c.In
	cur.Out += c.Out
	cur.S2 += c.S2
	cur.S3 += c.S3
	cur.S4 += c.S4
	cur.S5 += c.S5
	cur.Blocked += c.Blocked
	if c.IPs > cur.IPs {
		cur.IPs = c.IPs
	}
	if c.Last > cur.Last {
		cur.Last = c.Last
	}
}

// DayOf is the rollup day of a time.
func DayOf(t time.Time) string { return t.UTC().Format("2006-01-02") }
