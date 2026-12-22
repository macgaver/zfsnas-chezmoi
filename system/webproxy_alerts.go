package system

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"zfsnas/internal/webaccess"
	"zfsnas/internal/webproxy"
)

// WebProxyAlert sends a notification (wired by handlers to internal/alerts:
// system cannot import it). key: one of the wp_* event keys of internal/alerts.
var WebProxyAlert func(key, subject, event, details string)

func wpAlert(key, subject, event, details string) {
	if WebProxyAlert != nil {
		go WebProxyAlert(key, subject, event, details)
	}
}

// ── Bans: at most 20 alerts an hour ──────────────────────────────────────

var (
	wpBanAlertMu sync.Mutex
	wpBanAlerts  []time.Time
)

func wpAlertBan(ip, reason, host string, until time.Time) {
	wpBanAlertMu.Lock()
	now := time.Now()
	keep := wpBanAlerts[:0]
	for _, t := range wpBanAlerts {
		if now.Sub(t) < time.Hour {
			keep = append(keep, t)
		}
	}
	wpBanAlerts = keep
	if len(wpBanAlerts) >= 20 {
		wpBanAlertMu.Unlock()
		return
	}
	wpBanAlerts = append(wpBanAlerts, now)
	wpBanAlertMu.Unlock()
	wpAlert("wp_auto_ban", "Web Proxy: "+ip+" blocked", "Address blocked automatically",
		fmt.Sprintf("%s was blocked until %s: %s (web address %s).", ip, until.Format("Jan 2 15:04"), reason, host))
}

// ── Certificates ─────────────────────────────────────────────────────────

// wpCertAlerted remembers expiry warnings sent (per cert name + threshold).
func wpCertExpiryCheck(configDir string, now time.Time) {
	c, err := webproxy.Load(configDir)
	if err != nil || !c.Enabled {
		return
	}
	statePath := filepath.Join(webproxy.Dir(configDir), "cert-alerts.json")
	sent := map[string]string{}
	if b, err := os.ReadFile(statePath); err == nil {
		_ = json.Unmarshal(b, &sent)
	}
	changed := false
	for _, n := range WebProxyCertNeeds(c) {
		leaf := WebProxyReadCert(configDir, n.Name)
		if leaf == nil {
			continue
		}
		left := leaf.NotAfter.Sub(now)
		level := ""
		switch {
		case left < 3*24*time.Hour:
			level = "3d"
		case left < 14*24*time.Hour:
			level = "14d"
		}
		key := n.Name + "@" + leaf.NotAfter.Format(time.RFC3339)
		if level == "" || sent[key] == level || (sent[key] == "3d" && level == "14d") {
			continue
		}
		sent[key], changed = level, true
		wpAlert("wp_cert_expiring", "Web Proxy: certificate expires soon", "Certificate expiring",
			fmt.Sprintf("The certificate for %v expires on %s (%d days). ZNAS keeps trying to renew it; see Web Proxy → Domains & certs for the reason.",
				n.Names, leaf.NotAfter.Format("Jan 2"), int(left.Hours()/24)))
	}
	if changed {
		b, _ := json.Marshal(sent)
		_ = writeFileAtomic(statePath, b, 0600)
	}
}

func wpAlertCertFailure(names []string, failures int, errText string) {
	if failures != 1 { // the first failure of a streak; retries are visible in the UI
		return
	}
	wpAlert("wp_cert_failed", "Web Proxy: certificate request failed", "Certificate request failed",
		fmt.Sprintf("ZNAS could not obtain a certificate for %v: %s. It will retry automatically (after 1 h, then 2 h, 4 h…).", names, errText))
}

// ── New countries & targets down (fed by the ingester) ───────────────────

// wpAccessWatch keeps per web address: countries seen and since when the
// address has had traffic (24 h of silent learning first), and upstream
// failure streaks.
type wpAccessWatch struct {
	FirstSeen map[string]time.Time       `json:"first_seen"`
	Countries map[string]map[string]bool `json:"countries"`
	downSince map[string]time.Time       // first upstream error of the current streak
	downSent  map[string]bool            // "down" alert sent for the streak
	errCount  map[string]int             //
}

func (g *wpIngester) watchPath() string {
	return filepath.Join(wpPaths(g.statsDir).Root, "access-watch.json")
}

func (g *wpIngester) watch() *wpAccessWatch {
	if g.aw != nil {
		return g.aw
	}
	g.aw = &wpAccessWatch{FirstSeen: map[string]time.Time{}, Countries: map[string]map[string]bool{}}
	if b, err := os.ReadFile(g.watchPath()); err == nil {
		_ = json.Unmarshal(b, g.aw)
	}
	if g.aw.FirstSeen == nil {
		g.aw.FirstSeen = map[string]time.Time{}
	}
	if g.aw.Countries == nil {
		g.aw.Countries = map[string]map[string]bool{}
	}
	g.aw.downSince, g.aw.downSent, g.aw.errCount = map[string]time.Time{}, map[string]bool{}, map[string]int{}
	return g.aw
}

func (g *wpIngester) saveWatch() {
	if g.aw == nil || g.statsDir == "" {
		return
	}
	b, _ := json.Marshal(g.aw)
	_ = writeFileAtomic(g.watchPath(), b, 0640)
}

// observeAccess runs for every event (under g.mu).
func (g *wpIngester) observeAccess(e *webaccess.Event, c *webproxy.Config) {
	if e.Host == "-" {
		return
	}
	w := g.watch()
	var fqdn string
	public := false
	for _, h := range c.Hosts {
		if h.ID == e.Host {
			fqdn, public = h.FQDN, h.Group != webproxy.GroupHome
		}
	}
	if fqdn == "" {
		return
	}
	if _, ok := w.FirstSeen[e.Host]; !ok {
		w.FirstSeen[e.Host] = e.Time
	}
	// New country: only a request that reached the site counts. Refusals,
	// the port-80 redirect, certificate checks and sign-in prompts or pages
	// are not visits (a scanner gets those without ever getting in).
	if public && e.CC != "" && !e.Local && e.Decision == "allowed" && e.Status > 0 && e.Status < 400 {
		m := w.Countries[e.Host]
		if m == nil {
			m = map[string]bool{}
			w.Countries[e.Host] = m
		}
		if !m[e.CC] {
			m[e.CC] = true
			if e.Time.Sub(w.FirstSeen[e.Host]) > 24*time.Hour {
				who := e.IP
				if e.Org != "" {
					who += " (" + e.Org + ")"
				}
				wpAlert("wp_new_country", "Web Proxy: "+fqdn+" opened from "+e.Country, "Access from a new country",
					fmt.Sprintf("%s was opened from %s, %s for the first time, by %s using %s.", fqdn, e.City, e.Country, who, e.Client().Label()))
			}
		}
	}
	// Target down: the app behind the address answers 502/504 (or not at all).
	if e.Decision == "allowed" && (e.Status == 502 || e.Status == 504) {
		if w.downSince[e.Host].IsZero() {
			w.downSince[e.Host] = e.Time
		}
		w.errCount[e.Host]++
		g.checkDown(e.Host, fqdn, e.Time)
	} else if e.Decision == "allowed" && e.Status > 0 && e.Status < 500 {
		if w.downSent[e.Host] {
			wpAlert("wp_target_up", "Web Proxy: "+fqdn+" is back", "Web address target recovered",
				fmt.Sprintf("The app behind %s answers again (it was down since %s).", fqdn, w.downSince[e.Host].Local().Format("15:04")))
		}
		delete(w.downSince, e.Host)
		delete(w.downSent, e.Host)
		delete(w.errCount, e.Host)
	}
}

// WebProxyDownAfter returns how long a target must fail before it is
// reported down (set by the handlers from the notification settings; nil:
// the default).
var WebProxyDownAfter func() time.Duration

const wpDownAfterDefault = 5 * time.Minute

func wpDownAfter() time.Duration {
	if WebProxyDownAfter != nil {
		if d := WebProxyDownAfter(); d > 0 {
			return d
		}
	}
	return wpDownAfterDefault
}

// checkDown sends the "down" alert once a failure streak has lasted the
// configured wait (with at least 3 failed requests). Called on each failed
// request and from the ingester tick, so the alert goes out on time even
// when no request arrives right after the wait ends.
func (g *wpIngester) checkDown(host, fqdn string, now time.Time) {
	w := g.aw
	if w == nil || w.downSent[host] || w.downSince[host].IsZero() || w.errCount[host] < 3 {
		return
	}
	if now.Sub(w.downSince[host]) < wpDownAfter() {
		return
	}
	w.downSent[host] = true
	wpAlert("wp_target_down", "Web Proxy: "+fqdn+" is not answering", "Web address target down",
		fmt.Sprintf("The app behind %s has not answered since %s (%d failed requests).", fqdn, w.downSince[host].Local().Format("15:04"), w.errCount[host]))
}

// checkDownAll re-checks every address with a failure streak (under g.mu).
func (g *wpIngester) checkDownAll(c *webproxy.Config, now time.Time) {
	if g.aw == nil || len(g.aw.downSince) == 0 {
		return
	}
	for _, h := range c.Hosts {
		if !g.aw.downSince[h.ID].IsZero() {
			g.checkDown(h.ID, h.FQDN, now)
		}
	}
}

// ── Weekly digest ────────────────────────────────────────────────────────

// wpDigestDue: Monday morning (local), at most once every 6 days.
func wpDigestDue(last, now time.Time) bool {
	return now.Weekday() == time.Monday && now.Hour() >= 7 && now.Hour() < 13 && now.Sub(last) > 6*24*time.Hour
}

// WebProxyMail sends one HTML e-mail to the e-mail alert recipients (set by
// the handlers package; nil in tests).
var WebProxyMail func(subject, html string) error

// WebProxySendDigest e-mails the report of the last 7 days now (Monday's
// automatic one, or "Send now" in the Web Proxy settings).
func WebProxySendDigest(configDir string, now time.Time) error {
	if WebProxyMail == nil {
		return fmt.Errorf("e-mail is not available")
	}
	html, err := WebProxyDigestHTML(configDir, now)
	if err != nil {
		return err
	}
	return WebProxyMail("Web Proxy weekly report", html)
}

func wpDigestTick(configDir string, now time.Time) {
	c, err := webproxy.Load(configDir)
	if err != nil || !c.Enabled || !c.Settings.WeeklyDigest {
		return
	}
	p := filepath.Join(webproxy.Dir(configDir), "digest.json")
	var st struct {
		Last time.Time `json:"last"`
	}
	if b, err := os.ReadFile(p); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	if !wpDigestDue(st.Last, now) {
		return
	}
	if err := WebProxySendDigest(configDir, now); err != nil {
		log.Printf("[webproxy] weekly summary e-mail: %v", err)
	}
	st.Last = now
	b, _ := json.Marshal(st)
	_ = writeFileAtomic(p, b, 0600)
}
