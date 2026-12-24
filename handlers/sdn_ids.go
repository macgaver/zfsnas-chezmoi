package handlers

// Firewall → intrusion detection (Phase 5): engine status, rule updates,
// alerts list, and ZNAS alert notifications for serious IDS alerts.

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"zfsnas/internal/alerts"
	"zfsnas/internal/audit"
	"zfsnas/internal/config"
	"zfsnas/internal/geoip"
	"zfsnas/internal/ids"
	"zfsnas/internal/sdn"
	"zfsnas/system"
)

// HandleSDNIDSStatus — GET /api/sdn/ids/status
func HandleSDNIDSStatus(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, map[string]any{
		"installed":          system.SDNSuricataInstalled(),
		"running":            system.SDNIDSRunning(),
		"update":             system.SDNIDSReadState(),
		"sources":            sdn.IDSSources,
		"default_categories": sdn.IDSDefaultCategories,
		"builtin_suppressed": sdn.IDSBuiltinSuppressed,
	})
}

// sdnIDSProxyMu guards AppConfig.IDSProxyIgnored.
var sdnIDSProxyMu sync.Mutex

// HandleSDNIDSProxyAdvice — GET /api/sdn/ids/proxy-advice: what intrusion
// detection lacks to see attacks sent through the web proxy. show: there is
// something to say; ignored: an admin chose to hide all of it.
func HandleSDNIDSProxyAdvice(appCfg *config.AppConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := sdnStoreFor(appCfg).LoadConfirmed()
		if err != nil {
			jsonErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		a, ok := system.SDNIDSProxyAdviceFor(c)
		items := a.Items()
		sdnIDSProxyMu.Lock()
		ignored := len(items) > 0
		for _, it := range items {
			ignored = ignored && slices.Contains(appCfg.IDSProxyIgnored, it)
		}
		sdnIDSProxyMu.Unlock()
		missing := ok && len(items) > 0
		jsonOK(w, map[string]any{"show": missing && !ignored, "ignored": missing && ignored, "advice": a})
	}
}

// HandleSDNIDSProxyIgnore — POST /api/sdn/ids/proxy-advice {ignore}: hide the
// notice for what is missing now (something new shows it again), or bring it
// back.
func HandleSDNIDSProxyIgnore(appCfg *config.AppConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Ignore bool `json:"ignore"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			jsonErr(w, http.StatusBadRequest, "invalid request body")
			return
		}
		var items []string
		if body.Ignore {
			c, err := sdnStoreFor(appCfg).LoadConfirmed()
			if err != nil {
				jsonErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			a, _ := system.SDNIDSProxyAdviceFor(c)
			items = a.Items()
		}
		sdnIDSProxyMu.Lock()
		defer sdnIDSProxyMu.Unlock()
		old := appCfg.IDSProxyIgnored
		appCfg.IDSProxyIgnored = items
		if err := config.SaveAppConfig(appCfg); err != nil {
			appCfg.IDSProxyIgnored = old
			jsonErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		sess := MustSession(r)
		details := "web proxy detection notice shown again"
		if body.Ignore {
			details = "web proxy detection notice ignored"
		}
		audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: audit.ActionUpdateSettings, Target: "ids",
			Result: audit.ResultOK, Details: details})
		jsonOK(w, map[string]bool{"ok": true})
	}
}

// HandleSDNIDSUpdate — POST /api/sdn/ids/update: download the rules now
// (in the background; the status shows progress).
func HandleSDNIDSUpdate(appCfg *config.AppConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := sdnStoreFor(appCfg).LoadConfirmed()
		if err != nil {
			jsonErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !c.IDS.Enabled {
			jsonErr(w, http.StatusBadRequest, "intrusion detection is off — turn it on and apply first")
			return
		}
		go system.SDNIDSUpdate(c) //nolint:errcheck — reported in the status
		jsonOK(w, map[string]bool{"started": true})
	}
}

type sdnIDSAlertView struct {
	ids.Group
	SrcCC     string `json:"src_cc,omitempty"`
	SrcCity   string `json:"src_city,omitempty"`
	DstCC     string `json:"dst_cc,omitempty"`
	Interface string `json:"interface,omitempty"` // Firewall interface id of in_iface
	Incoming  bool   `json:"incoming"`            // the source is outside
	Dir       string `json:"dir"`                 // in (from the Internet) | out (to the Internet) | internal
	Open      bool   `json:"open"`                // in: a targeted port is open in the firewall; out/internal: always true
}

// sdnIsLocalAddr: an address of this server (stubbed in tests).
var sdnIsLocalAddr = system.SDNIsLocalAddr

// sdnIDSClassify orients an alert (src = who started the connection) and,
// for one started from the Internet, tells whether it targeted a port the
// firewall lets in — the rest are probes the firewall dropped anyway.
// An alert from the Internet seen on an inside interface (a LAN, or a
// watched VMs & Containers network such as host-nat) was seen after the
// firewall let it through: its port is open by definition.
func sdnIDSClassify(c *sdn.Config, env sdn.Env, ifaceID, inDev, src, dst, proto string, ports []int) (dir string, open bool) {
	outside := func(s string) bool {
		a, err := netip.ParseAddr(s)
		return err == nil && geoip.IsPublic(a) && !sdnIsLocalAddr(a)
	}
	switch {
	case outside(src):
		dir = "in"
	case outside(dst):
		return "out", true
	default:
		return "internal", true
	}
	if c == nil || sdnIDSInside(c, ifaceID, inDev) {
		return dir, true
	}
	p := strings.ToLower(proto)
	if p != "tcp" && p != "udp" {
		return dir, c.PortOpen(ifaceID, p, 0, env)
	}
	for _, port := range ports {
		if c.PortOpen(ifaceID, p, port, env) {
			return dir, true
		}
	}
	return dir, false
}

// sdnIDSInside: the alert's interface is not an Internet link — a Firewall
// interface that is not a WAN, or a watched VMs & Containers network.
func sdnIDSInside(c *sdn.Config, ifaceID, inDev string) bool {
	if in := c.InterfaceByID(ifaceID); in != nil {
		return in.Role != "wan"
	}
	for _, n := range c.IDS.Networks {
		if n.Name == inDev {
			return true
		}
	}
	return false
}

// HandleSDNIDSAlerts — GET /api/sdn/ids/alerts?hours=24
func HandleSDNIDSAlerts(appCfg *config.AppConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
		if hours <= 0 || hours > 24*30 {
			hours = 24
		}
		c, _ := sdnStoreFor(appCfg).LoadConfirmed()
		byDev := map[string]string{}
		if c != nil {
			for _, in := range c.Interfaces {
				byDev[in.Device], byDev[in.L3Device()] = in.ID, in.ID
			}
		}
		geo, env := system.SDNGeo(), sdnEnvFor(appCfg)
		out := []sdnIDSAlertView{}
		for _, g := range system.SDNIDSStore().List(time.Now().Add(-time.Duration(hours) * time.Hour)) {
			v := sdnIDSAlertView{Group: g, Interface: byDev[g.InIface]}
			if a, err := netip.ParseAddr(g.Src); err == nil {
				in := geo.Lookup(a)
				v.SrcCC, v.SrcCity, v.Incoming = in.CountryCode, in.City, geoip.IsPublic(a)
			}
			if a, err := netip.ParseAddr(g.Dst); err == nil {
				v.DstCC = geo.Lookup(a).CountryCode
			}
			ports := g.Ports
			if len(ports) == 0 {
				ports = []int{g.DstPort}
			}
			v.Dir, v.Open = sdnIDSClassify(c, env, v.Interface, g.InIface, g.Src, g.Dst, g.Proto, ports)
			v.Incoming = v.Dir == "in"
			out = append(out, v)
		}
		jsonOK(w, out)
	}
}

// sdnIDSSuppressedBy: does a suppress entry silence this alert group? An
// entry for one address matches either side, as Suricata's by_either does.
func sdnIDSSuppressedBy(list []sdn.IDSSuppress, g ids.Group) bool {
	for _, s := range list {
		if s.SID == g.SID && (s.IP == "" || s.IP == g.Src || s.IP == g.Dst) {
			return true
		}
	}
	return false
}

// HandleSDNIDSClearAlerts — DELETE /api/sdn/ids/alerts?scope=suppressed|all:
// forget the alerts of the suppressed signatures (running configuration and
// draft), or the whole alert history.
func HandleSDNIDSClearAlerts(appCfg *config.AppConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		scope := r.URL.Query().Get("scope")
		var drop func(ids.Group) bool
		switch scope {
		case "all":
			drop = func(ids.Group) bool { return true }
		case "suppressed":
			list := append([]sdn.IDSSuppress{}, sdn.IDSBuiltinSuppressed...)
			st := sdnStoreFor(appCfg)
			if c, err := st.LoadConfirmed(); err == nil && c != nil {
				list = append(list, c.IDS.Suppressed...)
			}
			if d, err := st.LoadDraft(); err == nil && d != nil && d.Config != nil {
				list = append(list, d.Config.IDS.Suppressed...)
			}
			system.SDNIDSRelayRefresh() // judge on the current setting
			// …and the web proxy's relayed decode alerts, filtered from now on
			drop = func(g ids.Group) bool {
				return sdnIDSSuppressedBy(list, g) || system.SDNIDSRelayNoise(g.Category, g.Src, g.Dst)
			}
		default:
			jsonErr(w, http.StatusBadRequest, "scope must be suppressed or all")
			return
		}
		store := system.SDNIDSStore()
		n := store.Delete(drop)
		if err := store.Save(); err != nil {
			jsonErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		sess := MustSession(r)
		what := "alerts of suppressed signatures"
		if scope == "all" {
			what = "all IDS alerts"
		}
		audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: audit.ActionSDNIDSClear, Target: "ids",
			Result: audit.ResultOK, Details: fmt.Sprintf("deleted %s (%d groups)", what, n)})
		jsonOK(w, map[string]int{"deleted": n})
	}
}

// HandleSDNHostNames — GET /api/sdn/ids/names?ip=…&ip=… (up to 16): the
// inside name and reverse-DNS name of each address, for the alert cards.
func HandleSDNHostNames(appCfg *config.AppConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, _ := sdnStoreFor(appCfg).LoadConfirmed()
		jsonOK(w, system.SDNHostNames(c, r.URL.Query()["ip"], time.Now()))
	}
}

// HandleSDNHostInfo — GET /api/sdn/hostinfo?ip=…[&live=1]: everything known
// about one inside address (the Firewall tables' hover card). live=1 answers
// only what changes by the second, for the open card's refresh.
func HandleSDNHostInfo(appCfg *config.AppConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, err := netip.ParseAddr(r.URL.Query().Get("ip"))
		if err != nil || !a.Is4() {
			jsonErr(w, http.StatusBadRequest, "not an IPv4 address")
			return
		}
		if r.URL.Query().Get("live") != "" {
			jsonOK(w, system.SDNHostLiveNow(a, time.Now()))
			return
		}
		c, err := sdnStoreFor(appCfg).LoadConfirmed()
		if err != nil {
			c = &sdn.Config{}
		}
		jsonOK(w, system.SDNHostInfoFor(c, a, time.Now()))
	}
}

// sdnIDSNotifier decides which alerts become ZNAS notifications: severity
// at or above the given level, once per signature and source an hour, and
// at most 20 an hour in all. Which severities are wanted is chosen per
// notification target (ids_high / ids_medium / ids_low).
type sdnIDSNotifier struct {
	mu     sync.Mutex
	seen   map[string]time.Time
	window time.Time
	count  int
}

func (n *sdnIDSNotifier) want(e ids.Event, level int, now time.Time) bool {
	if level <= 0 || e.Severity <= 0 || e.Severity > level {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.seen == nil {
		n.seen = map[string]time.Time{}
	}
	if now.Sub(n.window) > time.Hour {
		n.window, n.count = now, 0
		for k, t := range n.seen {
			if now.Sub(t) > time.Hour {
				delete(n.seen, k)
			}
		}
	}
	k := strconv.Itoa(e.SID) + "|" + e.Src
	if t, ok := n.seen[k]; ok && now.Sub(t) < time.Hour {
		return false
	}
	if n.count >= 20 {
		return false
	}
	n.seen[k] = now
	n.count++
	return true
}

// StartSDNIDSAlerts hooks the alert stream to ZNAS notifications.
func StartSDNIDSAlerts(appCfg *config.AppConfig) {
	var mu sync.Mutex
	level, loaded := 0, time.Time{}
	var cfg *sdn.Config
	var subs *alerts.AlertConfig // notification targets, re-read with cfg
	n := &sdnIDSNotifier{}
	system.SDNIDSOnAlert = func(e ids.Event) {
		mu.Lock()
		if time.Since(loaded) > time.Minute {
			level, loaded, cfg = 0, time.Now(), nil
			subs, _ = alerts.Load()
			if c, err := sdnStoreFor(appCfg).LoadConfirmed(); err == nil && c.IDS.Enabled {
				level, cfg = 3, c
			}
		}
		lv, c, ac := level, cfg, subs
		mu.Unlock()
		// A probe of a closed port from the Internet: the firewall dropped it — no notification.
		if c != nil {
			ifaceID := ""
			for _, in := range c.Interfaces {
				if in.Device == e.InIface || in.L3Device() == e.InIface {
					ifaceID = in.ID
				}
			}
			if _, open := sdnIDSClassify(c, sdnEnvFor(appCfg), ifaceID, e.InIface, e.Src, e.Dst, e.Proto, []int{e.DstPort}); !open {
				return
			}
		}
		key := map[int]alerts.EventKey{1: alerts.EventIDSHigh, 2: alerts.EventIDSMedium, 3: alerts.EventIDSLow}[e.Severity]
		if key == "" || lv == 0 {
			return
		}
		// Nobody subscribed to this severity: skip before it uses the hourly budget.
		if ac == nil || !alerts.AnyTargetWants(ac, key) {
			return
		}
		if !n.want(e, lv, time.Now()) {
			return
		}
		sev := map[int]string{1: "high", 2: "medium", 3: "low"}[e.Severity]
		behind := func(public, inside string) string { // the inside host behind our public address (NAT)
			if inside == "" {
				return public
			}
			return inside + " (via " + public + ")"
		}
		from := behind(e.Src, e.SrcInside)
		if e.Via != "" && e.Via != e.Src {
			from = e.Src + " (through the web proxy)"
		} else if e.Via != "" {
			from = "a web proxy visitor (" + e.Src + ")"
		}
		body := fmt.Sprintf("%s (signature %d, %s severity)\n%s:%d → %s:%d %s on %s at %s.\nCategory: %s",
			e.Signature, e.SID, sev, from, e.SrcPort, behind(e.Dst, e.DstInside), e.DstPort, e.Proto, e.InIface, e.Time.Local().Format("15:04:05"), e.Category)
		go func() {
			if err := alerts.Send(key, "IDS: "+e.Signature, "Firewall IDS Alert", body); err != nil {
				log.Printf("[alerts] ids: %v", err)
			}
		}()
	}
}

// HandleSDNIDSRule — GET /api/sdn/ids/rule?sid=N: the installed signature,
// parsed, for the explanation popup.
func HandleSDNIDSRule(appCfg *config.AppConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sid, err := strconv.Atoi(r.URL.Query().Get("sid"))
		if err != nil || sid <= 0 {
			jsonErr(w, http.StatusBadRequest, "sid must be a positive number")
			return
		}
		c, err := sdnStoreFor(appCfg).LoadConfirmed()
		if err != nil {
			jsonErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		rule, ok := system.SDNIDSRule(c, sid)
		if !ok {
			jsonErr(w, http.StatusNotFound, fmt.Sprintf("signature %d is not in the installed rules (removed by a rule update, or a rule set that is no longer selected)", sid))
			return
		}
		jsonOK(w, rule)
	}
}

// HandleSDNIDSCVE — GET /api/sdn/ids/cve?id=CVE-…: the NVD record and EPSS
// score of a CVE a signature references (fetched from the Internet, cached).
func HandleSDNIDSCVE(w http.ResponseWriter, r *http.Request) {
	id := system.NormalizeCVE(r.URL.Query().Get("id"))
	if id == "" {
		jsonErr(w, http.StatusBadRequest, "not a CVE id")
		return
	}
	c, err := system.SDNCVEInfo(id)
	if err != nil {
		jsonErr(w, http.StatusBadGateway, err.Error())
		return
	}
	jsonOK(w, c)
}
