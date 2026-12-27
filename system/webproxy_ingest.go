package system

// Web Proxy access-log ingester (release phase 7).
//
// nginx (inside znas-proxy) appends one JSON line per request to
// <stats>/webproxy/raw/access.log on the host share. This goroutine tails
// it, enriches every line (location, network, device, reputation, known
// visitor), and keeps:
//
//	<stats>/webproxy/logs/YYYY-MM-DD.jsonl.gz   enriched requests (gzip members appended)
//	<stats>/webproxy/rollup/YYYY-MM-DD.json     hourly + per-dimension summaries
//	<stats>/webproxy/visits/YYYY-MM-DD.jsonl    finished visits ("who")
//
// It also feeds the automatic blocking and the live view. The read offset
// is remembered, so a portal restart loses nothing: nginx keeps writing to
// the share meanwhile and the ingester catches up.

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"zfsnas/internal/durable"

	"zfsnas/internal/geoip"
	"zfsnas/internal/webaccess"
	"zfsnas/internal/webproxy"
)

const (
	wpRawRotateSize = 32 << 20 // rotate the raw file past 32 MB…
	wpRawMaxRead    = 8 << 20  // …and read at most 8 MB per tick
	// Logs, summaries, finished visits and the read position are saved
	// TOGETHER: a restart must neither lose summaries nor count lines twice.
	wpSaveEvery = time.Minute
	wpLiveKeep  = 500
)

// WebProxyStatsPaths is where everything lives for a stats directory.
type WebProxyStatsPaths struct{ Root, Raw, Logs, Rollup, Visits string }

func wpPaths(statsDir string) WebProxyStatsPaths {
	root := filepath.Join(statsDir, "webproxy")
	return WebProxyStatsPaths{Root: root, Raw: filepath.Join(root, "raw"), Logs: filepath.Join(root, "logs"),
		Rollup: filepath.Join(root, "rollup"), Visits: filepath.Join(root, "visits")}
}

type wpIngestState struct {
	Inode    uint64 `json:"inode"`
	Offset   int64  `json:"offset"`
	Draining string `json:"draining,omitempty"` // rotated file still being read
	DrainOff int64  `json:"drain_offset,omitempty"`
	Skipped  int64  `json:"skipped,omitempty"` // malformed lines, ever
}

// wpIngester is the singleton.
type wpIngester struct {
	mu        sync.Mutex
	configDir string
	statsDir  string
	st        wpIngestState
	en        *webaccess.Enricher
	day       *webaccess.DayRollup
	visits    *webaccess.Visits
	bans      *webaccess.BanWatch
	logBuf    map[string]*bytes.Buffer // day → pending enriched lines
	lastLog   time.Time
	lastRoll  time.Time
	lastRet   time.Time
	live      []webaccess.Event
	subs      map[chan webaccess.Event]bool
	repCache  map[string][]string
	repStamp  time.Time
	lanCache  []netip.Prefix
	lanStamp  time.Time
	labels    map[string]string
	labelsMod time.Time
	aw        *wpAccessWatch
}

var wpIng = &wpIngester{subs: map[chan webaccess.Event]bool{}}

var wpIngestOnce sync.Once

// StartWebProxyIngest runs the ingester (idles while there is no stats
// directory). Call once from the portal.
func StartWebProxyIngest(configDir string) {
	wpIngestOnce.Do(func() {
		wpIng.configDir = configDir
		WebProxyBansFunc = WebProxyActiveBans
		startWebProxyBanExpiry(configDir)
		go func() {
			tick := time.NewTicker(2 * time.Second)
			defer tick.Stop()
			for range tick.C {
				c, err := webproxy.Load(configDir)
				if err != nil || !c.Enabled || c.Settings.StatsDir == "" {
					continue
				}
				wpIng.tick(c, time.Now())
			}
		}()
	})
}

func (g *wpIngester) tick(c *webproxy.Config, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.statsDir != c.Settings.StatsDir {
		g.flushAll(now)
		g.statsDir = c.Settings.StatsDir
		g.loadState()
		g.day = nil
		g.visits = webaccess.NewVisits()
		g.loadOpenVisits()
		g.bans = webaccess.NewBanWatch()
		g.logBuf = map[string]*bytes.Buffer{}
		g.aw = nil
	}
	if g.en == nil {
		g.en = &webaccess.Enricher{Geo: g.geo, Lists: g.lists, Labels: g.label, Local: g.local}
	}
	p := wpPaths(g.statsDir)
	_ = os.MkdirAll(p.Raw, 0755)
	if g.readRaw(p, c, now) { // still catching up: the recovery may be in what is left
		g.checkDownAll(c, now)
	}
	if now.Sub(g.lastLog) >= wpSaveEvery {
		for _, v := range g.visits.Sweep(now) {
			g.writeVisit(p, v)
		}
		g.bans.Prune(now)
		g.lastLog = now
		g.flushAll(now)
		g.saveWatch()
	}
	if now.Sub(g.lastRet) >= 6*time.Hour {
		g.retention(p, c, now)
		g.lastRet = now
	}
}

// ── Reading the raw file ─────────────────────────────────────────────────

func inodeOf(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}

// readRaw reads what nginx appended; reports whether it reached the end.
func (g *wpIngester) readRaw(p WebProxyStatsPaths, c *webproxy.Config, now time.Time) bool {
	live := filepath.Join(p.Raw, "access.log")
	// 1. Finish a rotated file first.
	if g.st.Draining != "" {
		if _, done := g.readFrom(g.st.Draining, &g.st.DrainOff, c, now); done {
			os.Remove(g.st.Draining)
			g.st.Draining, g.st.DrainOff = "", 0
		} else {
			return false
		}
	}
	fi, err := os.Stat(live)
	if err != nil {
		return true
	}
	if ino := inodeOf(fi); ino != g.st.Inode {
		g.st.Inode, g.st.Offset = ino, 0 // new file (rotated, or the share was recreated)
	}
	if fi.Size() < g.st.Offset {
		g.st.Offset = 0 // truncated by someone
	}
	_, caughtUp := g.readFrom(live, &g.st.Offset, c, now)
	// 2. Rotate a big file once fully read: rename, ask nginx to reopen,
	// keep reading the renamed file until it is complete.
	if fi.Size() > wpRawRotateSize && g.st.Offset >= fi.Size() {
		old := live + "." + now.UTC().Format("20060102T150405")
		if os.Rename(live, old) == nil {
			g.st.Draining, g.st.DrainOff = old, g.st.Offset
			g.st.Inode, g.st.Offset = 0, 0
			go func() { _, _ = webProxyExec(nil, `nginx -s reopen`) }()
		}
	}
	return caughtUp
}

// readFrom processes complete lines from *off; reports whether the file is
// at EOF (nothing left after a short wait for nginx's buffered write).
func (g *wpIngester) readFrom(path string, off *int64, c *webproxy.Config, now time.Time) (int, bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, true
	}
	defer f.Close()
	if _, err := f.Seek(*off, io.SeekStart); err != nil {
		return 0, true
	}
	buf := make([]byte, wpRawMaxRead)
	n, _ := io.ReadFull(f, buf)
	data := buf[:n]
	last := bytes.LastIndexByte(data, '\n')
	if last < 0 {
		return 0, n == 0
	}
	count := 0
	for _, line := range bytes.Split(data[:last], []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		e, err := webaccess.ParseLine(line)
		if err != nil {
			g.st.Skipped++
			continue
		}
		g.process(&e, c, now)
		count++
	}
	*off += int64(last + 1)
	return count, last+1 == n && n < wpRawMaxRead
}

func (g *wpIngester) process(e *webaccess.Event, c *webproxy.Config, now time.Time) {
	g.en.Enrich(e)
	day := webaccess.DayOf(e.Time)
	if g.day == nil || g.day.Date != day {
		if g.day != nil {
			g.flushRollup(wpPaths(g.statsDir))
		}
		g.day = g.loadRollup(day)
	}
	g.day.Add(e)
	if closed := g.visits.Add(e); closed != nil {
		g.writeVisit(wpPaths(g.statsDir), closed)
	}
	b, _ := json.Marshal(e)
	lb := g.logBuf[day]
	if lb == nil {
		lb = &bytes.Buffer{}
		g.logBuf[day] = lb
	}
	lb.Write(b)
	lb.WriteByte('\n')
	if lb.Len() > 4<<20 {
		g.flushLogs(wpPaths(g.statsDir))
	}
	g.observeAccess(e, c)
	// Automatic blocking: only on addresses reachable from the internet,
	// unless turned off in the settings.
	if c != nil && !c.Settings.AutoBlockOff {
		if ban, why := g.bans.ObserveWith(e, WebProxyBanRules(c.Settings)); ban && g.hostPublic(c, e.Host) {
			go WebProxyBan(g.configDir, e.IP, why, e.Host, false)
		}
	}
	// Live view.
	g.live = append(g.live, *e)
	if len(g.live) > wpLiveKeep {
		g.live = g.live[len(g.live)-wpLiveKeep:]
	}
	for ch := range g.subs {
		select {
		case ch <- *e:
		default: // a slow viewer drops lines rather than stalling the ingester
		}
	}
}

func (g *wpIngester) hostPublic(c *webproxy.Config, hostID string) bool {
	for _, h := range c.Hosts {
		if h.ID == hostID {
			return h.Group != webproxy.GroupHome
		}
	}
	return hostID == "-" // unknown-name probes from the internet
}

// ── Writing ──────────────────────────────────────────────────────────────

func (g *wpIngester) flushLogs(p WebProxyStatsPaths) {
	if len(g.logBuf) == 0 {
		return
	}
	_ = os.MkdirAll(p.Logs, 0755)
	for day, b := range g.logBuf {
		if b.Len() == 0 {
			continue
		}
		f, err := os.OpenFile(filepath.Join(p.Logs, day+".jsonl.gz"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
		if err != nil {
			log.Printf("[webproxy] write log: %v", err)
			continue
		}
		zw := gzip.NewWriter(f) // one gzip member per flush; readers see one stream
		_, _ = zw.Write(b.Bytes())
		_ = zw.Close()
		_ = f.Close()
		b.Reset()
	}
	for day, b := range g.logBuf {
		if b.Len() == 0 && day != webaccess.DayOf(time.Now()) {
			delete(g.logBuf, day)
		}
	}
}

func (g *wpIngester) loadRollup(day string) *webaccess.DayRollup {
	d := webaccess.NewDayRollup(day)
	if b, err := os.ReadFile(filepath.Join(wpPaths(g.statsDir).Rollup, day+".json")); err == nil {
		var old webaccess.DayRollup
		if json.Unmarshal(b, &old) == nil && old.Hours != nil {
			d.Merge(&old)
		}
	}
	return d
}

func (g *wpIngester) flushRollup(p WebProxyStatsPaths) {
	if g.day == nil {
		return
	}
	g.day.Trim()
	b, err := json.Marshal(g.day)
	if err != nil {
		return
	}
	_ = os.MkdirAll(p.Rollup, 0755)
	_ = writeFileAtomic(filepath.Join(p.Rollup, g.day.Date+".json"), b, 0640)
}

func (g *wpIngester) writeVisit(p WebProxyStatsPaths, v *webaccess.Visit) {
	_ = os.MkdirAll(p.Visits, 0755)
	b, _ := json.Marshal(v)
	f, err := os.OpenFile(filepath.Join(p.Visits, webaccess.DayOf(v.Start)+".jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
	if err != nil {
		return
	}
	f.Write(append(b, '\n'))
	f.Close()
}

func (g *wpIngester) flushAll(now time.Time) {
	if g.statsDir == "" {
		return
	}
	p := wpPaths(g.statsDir)
	g.flushLogs(p)
	g.flushRollup(p)
	g.saveState()
	go webProxySessionFlush() // sessions' "last seen", same rhythm
}

// WebProxyIngestFlush writes everything pending (shutdown, tests).
func WebProxyIngestFlush() {
	wpIng.mu.Lock()
	defer wpIng.mu.Unlock()
	wpIng.flushAll(time.Now())
	go webProxySessionFlush()
}

func (g *wpIngester) statePath() string {
	return filepath.Join(wpPaths(g.statsDir).Root, "ingest.json")
}

func (g *wpIngester) openVisitsPath() string {
	return filepath.Join(wpPaths(g.statsDir).Root, "open-visits.json")
}

func (g *wpIngester) loadState() {
	g.st = wpIngestState{}
	if b, err := os.ReadFile(g.statePath()); err == nil {
		_ = json.Unmarshal(b, &g.st)
	}
}

// loadOpenVisits restores the visits going on at the last save.
func (g *wpIngester) loadOpenVisits() {
	if b, err := os.ReadFile(g.openVisitsPath()); err == nil {
		m := map[string]webaccess.Visit{}
		if json.Unmarshal(b, &m) == nil {
			g.visits.Restore(m)
		}
	}
}

func (g *wpIngester) saveState() {
	if g.statsDir == "" {
		return
	}
	b, _ := json.Marshal(g.st)
	_ = os.MkdirAll(filepath.Dir(g.statePath()), 0755)
	_ = writeFileAtomic(g.statePath(), b, 0640)
	if g.visits != nil {
		vb, _ := json.Marshal(g.visits.Snapshot())
		_ = writeFileAtomic(g.openVisitsPath(), vb, 0640)
	}
}

// retention deletes what is older than the configured periods: raw logs and
// visits after RetentionDays, summaries after two years.
func (g *wpIngester) retention(p WebProxyStatsPaths, c *webproxy.Config, now time.Time) {
	days := c.Settings.RetentionDays
	if days <= 0 {
		days = webproxy.DefaultRetentionDays
	}
	prune := func(dir, suffix string, keep int) {
		cut := now.AddDate(0, 0, -keep).UTC().Format("2006-01-02")
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			name := strings.TrimSuffix(e.Name(), suffix)
			if len(name) == 10 && name < cut && strings.HasSuffix(e.Name(), suffix) {
				os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
	prune(p.Logs, ".jsonl.gz", days)
	prune(p.Visits, ".jsonl", days)
	prune(filepath.Join(p.Root, "logins"), ".jsonl", days)
	prune(p.Rollup, ".json", 730)
}

// ── Enrichment sources ───────────────────────────────────────────────────

func (g *wpIngester) geo(a netip.Addr) webaccess.GeoInfo {
	r := SDNGeo()
	if r == nil {
		return webaccess.GeoInfo{}
	}
	i := r.Lookup(a)
	return webaccess.GeoInfo{CC: i.CountryCode, Country: i.Country, City: i.City, Lat: i.Lat, Lon: i.Lon, ASN: i.ASN, Org: i.ASOrg}
}

func (g *wpIngester) lists(a netip.Addr) []string {
	if time.Since(g.repStamp) > 10*time.Minute || len(g.repCache) > 50000 {
		g.repCache, g.repStamp = map[string][]string{}, time.Now()
	}
	k := a.String()
	if v, ok := g.repCache[k]; ok {
		return v
	}
	if !geoip.IsPublic(a) {
		return nil // bogon ranges in the lists match every private address
	}
	var hits []string
	if rd := RepDirInUse(); rd != "" {
		for _, l := range sdnRepLists {
			ps, _ := sdnRepLoad(filepath.Join(rd, l.ID+".txt"))
			for _, p := range ps {
				if p.Contains(a) {
					hits = append(hits, l.ID)
					break
				}
			}
		}
	}
	g.repCache[k] = hits
	return hits
}

func (g *wpIngester) local(a netip.Addr) bool {
	if time.Since(g.lanStamp) > time.Minute {
		g.lanCache, g.lanStamp = WebProxyLANPrefixes(), time.Now()
	}
	for _, p := range g.lanCache {
		if p.Contains(a) {
			return true
		}
	}
	return a.IsLoopback()
}

// Known visitors: config/webproxy/labels.json {"203.0.113.7": "Mom", "198.51.100.0/24": "Office"}.
func (g *wpIngester) label(a netip.Addr) string {
	p := filepath.Join(webproxy.Dir(g.configDir), "labels.json")
	if fi, err := os.Stat(p); err == nil && !fi.ModTime().Equal(g.labelsMod) {
		g.labels, g.labelsMod = map[string]string{}, fi.ModTime()
		if b, err := os.ReadFile(p); err == nil {
			_ = json.Unmarshal(b, &g.labels)
		}
	}
	if l := g.labels[a.String()]; l != "" {
		return l
	}
	best, bestBits := "", -1
	for k, l := range g.labels {
		if pf, err := netip.ParsePrefix(k); err == nil && pf.Contains(a) && pf.Bits() > bestBits {
			best, bestBits = l, pf.Bits()
		}
	}
	return best
}

// ── Live view ────────────────────────────────────────────────────────────

// WebProxyLiveSubscribe returns the recent events and a channel of new
// ones; call the cancel func when done.
func WebProxyLiveSubscribe() ([]webaccess.Event, <-chan webaccess.Event, func()) {
	wpIng.mu.Lock()
	defer wpIng.mu.Unlock()
	ch := make(chan webaccess.Event, 256)
	wpIng.subs[ch] = true
	recent := append([]webaccess.Event(nil), wpIng.live...)
	return recent, ch, func() {
		wpIng.mu.Lock()
		delete(wpIng.subs, ch)
		wpIng.mu.Unlock()
	}
}

// WebProxyOpenVisits are the visits still going on.
func WebProxyOpenVisits() []webaccess.Visit {
	wpIng.mu.Lock()
	defer wpIng.mu.Unlock()
	if wpIng.visits == nil {
		return nil
	}
	return wpIng.visits.Open()
}

// WebProxyTodayRollup is a copy of today's summaries as they stand.
func WebProxyTodayRollup() *webaccess.DayRollup {
	wpIng.mu.Lock()
	defer wpIng.mu.Unlock()
	if wpIng.day == nil {
		return nil
	}
	b, _ := json.Marshal(wpIng.day)
	var d webaccess.DayRollup
	_ = json.Unmarshal(b, &d)
	return &d
}

// ── Bans ─────────────────────────────────────────────────────────────────

func wpBansPath(configDir string) string { return filepath.Join(webproxy.Dir(configDir), "bans.json") }

var wpBansMu sync.Mutex

// LoadWebProxyBans returns every remembered ban (active and past: the past
// ones drive the doubling of repeat bans).
func LoadWebProxyBans(configDir string) map[string]webaccess.Ban {
	m := map[string]webaccess.Ban{}
	if b, err := os.ReadFile(wpBansPath(configDir)); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func saveWebProxyBans(configDir string, m map[string]webaccess.Ban) {
	// Forget bans that ended more than 30 days ago.
	for k, b := range m {
		if time.Since(b.Until) > 30*24*time.Hour {
			delete(m, k)
		}
	}
	b, _ := json.MarshalIndent(m, "", " ")
	_ = os.MkdirAll(webproxy.Dir(configDir), 0700)
	_ = durable.WriteFile(wpBansPath(configDir), b, 0600)
}

// WebProxyBanRules are the automatic-blocking rules of the settings.
func WebProxyBanRules(s webproxy.Settings) webaccess.BanRules {
	r := webaccess.DefaultBanRules()
	if s.BlockLogins > 0 {
		r.Logins = s.BlockLogins
	}
	if s.BlockErrors > 0 {
		r.Errors = s.BlockErrors
	}
	switch {
	case s.BlockMinutes == webproxy.BlockUntilLifted:
		r.First = webaccess.BanForever
	case s.BlockMinutes > 0:
		r.First = time.Duration(s.BlockMinutes) * time.Minute
	}
	if s.BlockMaxMinutes > 0 {
		r.Max = time.Duration(s.BlockMaxMinutes) * time.Minute
	}
	r.NoDoubling = s.BlockNoDoubling
	return r
}

// WebProxyBan blocks an address (automatic or by hand) and applies it.
func WebProxyBan(configDir, ip, reason, host string, manual bool) error {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return err
	}
	rules := webaccess.DefaultBanRules()
	if c, err := webproxy.Load(configDir); err == nil {
		if !manual && c.Settings.AutoBlockOff {
			return nil // turned off since the threshold was crossed
		}
		rules = WebProxyBanRules(c.Settings)
	}
	wpBansMu.Lock()
	m := LoadWebProxyBans(configDir)
	prev := m[a.String()]
	if !manual && time.Now().Before(prev.Until) {
		wpBansMu.Unlock()
		return nil // already banned
	}
	n := prev.Count + 1
	until := time.Now().Add(rules.Duration(n))
	if manual {
		until = time.Now().Add(webaccess.BanForever) // until lifted by hand
	}
	m[a.String()] = webaccess.Ban{IP: a.String(), Until: until, Count: n, Reason: reason, Host: host, At: time.Now(), Manual: manual}
	saveWebProxyBans(configDir, m)
	wpBansMu.Unlock()
	log.Printf("[webproxy] banned %s until %s: %s", a, until.Format(time.RFC3339), reason)
	if !manual {
		wpAlertBan(a.String(), reason, host, until)
	}
	webProxyBanSyncSoon(configDir)
	return nil
}

// WebProxyUnban lifts a ban now (the count is kept for the doubling).
func WebProxyUnban(configDir, ip string) {
	wpBansMu.Lock()
	m := LoadWebProxyBans(configDir)
	if b, ok := m[ip]; ok {
		b.Until = time.Now()
		m[ip] = b
		saveWebProxyBans(configDir, m)
	}
	wpBansMu.Unlock()
	webProxyBanSyncSoon(configDir)
}

// WebProxyActiveBans is the RenderEnv.Bans source.
func WebProxyActiveBans() []netip.Prefix { return webProxyActiveBansIn(wpIng.configDir) }

// webProxyActiveBansIn also feeds the Firewall auto group "wp-blocked".
func webProxyActiveBansIn(configDir string) []netip.Prefix {
	out := []netip.Prefix{}
	if configDir == "" {
		return out
	}
	if c, err := webproxy.Load(configDir); err != nil || !c.Enabled {
		return out // feature off: nothing is blocked (Firewall group empties too)
	}
	now := time.Now()
	for _, b := range LoadWebProxyBans(configDir) {
		if now.Before(b.Until) {
			if a, err := netip.ParseAddr(b.IP); err == nil {
				out = append(out, netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr().Less(out[j].Addr()) })
	return out
}

var (
	wpBanSyncMu    sync.Mutex
	wpBanSyncTimer *time.Timer
)

// webProxyBanSyncSoon re-renders within 15 s, coalescing bursts (a scan
// tripping many bans at once costs one reload).
func webProxyBanSyncSoon(configDir string) {
	wpBanSyncMu.Lock()
	defer wpBanSyncMu.Unlock()
	if wpBanSyncTimer != nil {
		return
	}
	wpBanSyncTimer = time.AfterFunc(15*time.Second, func() {
		wpBanSyncMu.Lock()
		wpBanSyncTimer = nil
		wpBanSyncMu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		if _, err := WebProxySync(ctx, configDir, nil); err != nil {
			log.Printf("[webproxy] applying bans: %v", err)
		}
		// Firewall rules using the "Web Proxy: blocked addresses" auto
		// group follow at once (no-op without the Firewall or such a rule).
		SDNRefreshAutoSets(configDir)
	})
}

// startWebProxyBanExpiry re-renders when a ban ends (so nginx forgets it).
func startWebProxyBanExpiry(configDir string) {
	go func() {
		last := map[string]bool{}
		for range time.Tick(time.Minute) {
			now := time.Now()
			active := map[string]bool{}
			for ip, b := range LoadWebProxyBans(configDir) {
				if now.Before(b.Until) {
					active[ip] = true
				}
			}
			for ip := range last {
				if !active[ip] {
					webProxyBanSyncSoon(configDir)
					break
				}
			}
			last = active
		}
	}()
}

// WebProxyMoveStats moves the access logs, summaries and visits from one
// statistics folder to another (a different pool was chosen), under the
// ingester's lock so nothing is written to the old place meanwhile. The
// location databases are not moved: they are shared and re-downloaded.
func WebProxyMoveStats(from, to string) error {
	if from == "" || to == "" || filepath.Clean(from) == filepath.Clean(to) {
		return nil
	}
	wpIng.mu.Lock()
	defer wpIng.mu.Unlock()
	if wpIng.statsDir == from {
		wpIng.flushAll(time.Now())
	}
	src, dst := wpPaths(from).Root, wpPaths(to).Root
	if _, err := os.Stat(src); err != nil {
		return nil // nothing collected there
	}
	if err := SDNMoveStats(src, dst); err != nil {
		return err
	}
	wpIng.statsDir = "" // the next tick reloads state, summaries and visits from the new place
	return nil
}
