package system

// Web Proxy manager: from config/webproxy.json to a live nginx generation.
// WebProxySync is the one entry point every change goes through (API saves,
// certificate renewals, target address changes, daily list refreshes).

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zfsnas/internal/config"
	"zfsnas/internal/sdn"
	"zfsnas/internal/webproxy"
)

// WebProxyCertDir is where the portal keeps issued certificates
// (config/webproxy/certs/<name>.crt|.key); they are pushed into the
// container's NginxCertDir.
func WebProxyCertDir(configDir string) string {
	return filepath.Join(webproxy.Dir(configDir), "certs")
}

// ── Certificates on the host ─────────────────────────────────────────────

type wpCert struct {
	name     string
	leaf     *x509.Certificate
	notAfter time.Time
}

// webProxyLoadCerts reads every certificate in the host cert dir.
func webProxyLoadCerts(configDir string) []wpCert {
	dir := WebProxyCertDir(configDir)
	ents, _ := os.ReadDir(dir)
	var out []wpCert
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".crt") {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".crt")
		if _, err := os.Stat(filepath.Join(dir, name+".key")); err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		kb, err := os.ReadFile(filepath.Join(dir, name+".key"))
		if err != nil {
			continue
		}
		// The pair must match and parse: a broken key must never reach
		// nginx (that address then waits on port 80 with a warning).
		if _, err := tls.X509KeyPair(b, kb); err != nil {
			continue
		}
		blk, _ := pem.Decode(b)
		if blk == nil {
			continue
		}
		leaf, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			continue
		}
		out = append(out, wpCert{name: name, leaf: leaf, notAfter: leaf.NotAfter})
	}
	return out
}

// webProxyCertFor picks, for a name, the valid certificate covering it that
// lasts longest (a renewed certificate replaces the old one naturally).
func webProxyCertFor(certs []wpCert, now time.Time) func(string) (webproxy.Cert, bool) {
	return func(fqdn string) (webproxy.Cert, bool) {
		var best *wpCert
		for i := range certs {
			c := &certs[i]
			// Expiry only: a host clock running behind must not refuse a
			// certificate issued "in its future" (browsers judge validity
			// with their own clock).
			if now.After(c.notAfter) {
				continue
			}
			if c.leaf.VerifyHostname(fqdn) != nil {
				continue
			}
			if best == nil || c.notAfter.After(best.notAfter) {
				best = c
			}
		}
		if best == nil {
			return webproxy.Cert{}, false
		}
		return webproxy.Cert{Name: best.name}, true
	}
}

// webProxyAddCertFiles copies the certificates a generation uses into it.
func webProxyAddCertFiles(configDir string, r *webproxy.Rendered) error {
	dir := WebProxyCertDir(configDir)
	for _, name := range r.Certs {
		for _, ext := range []string{".crt", ".key"} {
			b, err := os.ReadFile(filepath.Join(dir, name+ext))
			if err != nil {
				return fmt.Errorf("certificate %s: %w", name, err)
			}
			r.Files["certs/"+name+ext] = string(b)
		}
	}
	return nil
}

// ── Targets ──────────────────────────────────────────────────────────────

// webProxyInstanceIP returns an instance's current global IPv4.
var webProxyInstanceIP = func(name string) (netip.Addr, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "incus", "query", "/1.0/instances/"+name+"/state")
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return netip.Addr{}, false
	}
	var st struct {
		Network map[string]lxdStateNetwork `json:"network"`
	}
	if json.Unmarshal(out, &st) != nil {
		return netip.Addr{}, false
	}
	names := make([]string, 0, len(st.Network))
	for n := range st.Network {
		names = append(names, n)
	}
	sort.Strings(names) // eth0 / enp5s0 before docker0 / podman1 / br-…
	for _, pref := range []func(string) bool{
		func(n string) bool { return n == "eth0" || strings.HasPrefix(n, "enp") || strings.HasPrefix(n, "ens") },
		func(n string) bool {
			return n != "lo" && !strings.HasPrefix(n, "docker") && !strings.HasPrefix(n, "br-") && !strings.HasPrefix(n, "podman") && !strings.HasPrefix(n, "veth")
		},
	} {
		for _, n := range names {
			if !pref(n) {
				continue
			}
			for _, a := range st.Network[n].Addresses {
				if a.Family == "inet" && a.Scope == "global" {
					if ip, err := netip.ParseAddr(a.Address); err == nil {
						return ip, true
					}
				}
			}
		}
	}
	return netip.Addr{}, false
}

// webProxyHostAddrFor returns the host's own address on the network the
// container sits on (how the container reaches the portal).
func webProxyHostAddrFor(containerIP netip.Addr) (netip.Addr, bool) {
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			p, err := netip.ParsePrefix(ipn.String())
			if err == nil && p.Contains(containerIP) && p.Addr() != containerIP {
				return p.Addr(), true
			}
		}
	}
	return netip.Addr{}, false
}

// webProxyResolve turns each enabled host's Target into the address nginx
// connects to. Hosts that cannot be resolved are left out (they answer 503).
func webProxyResolve(c *webproxy.Config, containerIP string, services []config.ServiceEntry, portalPort int) map[string]netip.AddrPort {
	out := map[string]netip.AddrPort{}
	ct, _ := netip.ParseAddr(containerIP)
	for _, h := range c.Hosts {
		if !h.Enabled {
			continue
		}
		t := h.Target
		port := uint16(t.Port)
		var ip netip.Addr
		ok := false
		switch t.Kind {
		case webproxy.TargetURL:
			ip, ok = parseAddr(t.Addr)
		case webproxy.TargetPortal:
			if ct.IsValid() {
				ip, ok = webProxyHostAddrFor(ct)
			}
			if portalPort > 0 && t.Port == 0 {
				port = uint16(portalPort)
			}
		case webproxy.TargetInstance, webproxy.TargetApp:
			ip, ok = webProxyInstanceIP(t.Ref)
		case webproxy.TargetService:
			for _, s := range services {
				if s.ID != t.Ref {
					continue
				}
				if ip, ok = parseAddr(s.IP); !ok && s.Instance != "" {
					ip, ok = webProxyInstanceIP(s.Instance)
				}
				break
			}
		}
		if ok && webproxy.ValidUpstreamAddr(ip) {
			out[h.ID] = netip.AddrPortFrom(ip, port)
		}
	}
	return out
}

func parseAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	return a, err == nil
}

// ── Lists ────────────────────────────────────────────────────────────────

// Cloudflare's published edge ranges (https://www.cloudflare.com/ips/),
// used until the daily download has a copy.
var cloudflareFallback = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
	"108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
	"162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
	"2a06:98c0::/29", "2c0f:f248::/32",
}

func webProxyCloudflare() []netip.Prefix {
	var out []netip.Prefix
	if rd := RepDirInUse(); rd != "" {
		for _, f := range []string{"cloudflare-v4.txt", "cloudflare-v6.txt"} {
			ps, _ := sdnRepLoad(filepath.Join(rd, f))
			out = append(out, ps...)
		}
	}
	if len(out) == 0 {
		for _, s := range cloudflareFallback {
			out = append(out, netip.MustParsePrefix(s))
		}
	}
	return out
}

// webProxyReputation is what "block addresses on reputation lists" blocks:
// the hijacked/criminal and the attack lists. Tor is not included — it is a
// choice an access group can make, not a reputation verdict.
func webProxyReputation() []netip.Prefix {
	rd := RepDirInUse()
	if rd == "" {
		return nil
	}
	var raw []netip.Prefix
	for _, id := range []string{"spamhaus-drop", "firehol-level1"} {
		ps, _ := sdnRepLoad(filepath.Join(rd, id+".txt"))
		raw = append(raw, ps...)
	}
	// FireHOL level 1 includes the "bogons": every private, local and
	// reserved range (10/8, 192.168/16…). Blocking them would lock out the
	// home network: keep only public ranges, as the Firewall does.
	var out []netip.Prefix
	for _, s := range sdn.CleanAutoCIDRs(raw) {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		} else if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

func webProxyCountryCIDRs(cc string) ([]netip.Prefix, error) {
	r := SDNGeo()
	if r == nil {
		return nil, nil // rendered empty, with a warning
	}
	ss, err := r.CountryCIDRs(cc)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out, nil
}

// ── Sync ─────────────────────────────────────────────────────────────────

// WebProxyPortalPort is the portal's HTTPS port (set from main.go).
var WebProxyPortalPort = 8443

// WebProxyBansFunc returns the current bans (set by the access-log ingester,
// phase 6/7). nil = none.
var WebProxyBansFunc func() []netip.Prefix

var wpSyncMu sync.Mutex

// WebProxySync renders the current configuration and makes it live. When
// the Web Proxy is disabled it deletes the container: everything worth
// keeping (settings, certificates, logs) lives outside it, and enabling the
// feature again creates a new one. The returned warnings are shown in the UI.
func WebProxySync(ctx context.Context, configDir string, logFn func(string)) ([]string, error) {
	wpSyncMu.Lock()
	defer wpSyncMu.Unlock()
	if logFn == nil {
		logFn = func(string) {}
	}
	c, err := webproxy.Load(configDir)
	if err != nil {
		return nil, err
	}
	if c.Enabled {
		SetWebProxyStatsDir(c.Settings.StatsDir)
	} else {
		SetWebProxyStatsDir("")
	}
	if !c.Enabled {
		_ = WebProxySyncLocalDNS(configDir) // removes the names
		_ = webProxySyncFirewallForwards(c, "")
		// No saved configuration (wrong folder, lost file) is not proof that
		// the feature was disabled: delete nothing then.
		if _, err := os.Stat(webproxy.Path(configDir)); err != nil {
			return nil, nil
		}
		if info := webProxyInfo(); info.Exists && info.IsOurs {
			if err := WebProxyDestroy(); err != nil {
				return nil, err
			}
			// The ACL made for it (absent when the proxy was on a LAN bridge).
			_, _ = webProxyIncus("network", "acl", "delete", webProxyACLName)
		}
		return nil, nil
	}
	if LoadWebProxyState(configDir).UserStopped {
		return []string{"The proxy is stopped: the change takes effect when you start it."}, nil
	}
	logDir := ""
	if c.Settings.StatsDir != "" {
		logDir = filepath.Join(c.Settings.StatsDir, "webproxy", "raw")
	}
	if err := WebProxyCreate(ctx, WebProxyCreateOptions{CPU: c.Settings.CPU, MemoryMB: c.Settings.MemoryMB, LogDir: logDir}, logFn); err != nil {
		return nil, err
	}
	if err := webProxyEnsureLogShare(logDir); err != nil {
		return nil, err
	}
	info := webProxyInfo()
	if !info.Running {
		if _, err := webProxyIncus("start", WebProxyInstance); err != nil {
			return nil, fmt.Errorf("start proxy container: %w", err)
		}
		for i := 0; i < 30 && info.IP == ""; i++ {
			time.Sleep(time.Second)
			info = webProxyInfo()
		}
	}
	// On a NAT network the outside world reaches 80/443 through the host:
	// the chosen addresses (Listening settings), else the main one.
	var listenWarn []string
	if webProxyOnNATNetwork() {
		primary, _ := hostPrimaryIPv4()
		if err := WebProxyPublishPorts(webProxyPubs(c, primary)); err != nil {
			if !strings.HasPrefix(err.Error(), "could not listen on") {
				return nil, fmt.Errorf("publish ports on the host: %w", err)
			}
			listenWarn = append(listenWarn, err.Error())
		}
		info = webProxyInfo() // the NIC may have been pinned to a static address
		if err := webProxySyncFirewallForwards(c, info.IP); err != nil {
			listenWarn = append(listenWarn, "internet interfaces: "+err.Error())
		}
	} else {
		WebProxyUnpublishPorts()
	}
	services, _ := config.LoadServices()
	var bans []netip.Prefix
	if WebProxyBansFunc != nil {
		bans = WebProxyBansFunc()
	}
	env := webproxy.RenderEnv{
		Gen:          WebProxyNewGen(time.Now()),
		Upstreams:    webProxyResolve(c, info.IP, services, WebProxyPortalPort),
		CertFor:      webProxyCertFor(webProxyLoadCerts(configDir), time.Now()),
		LAN:          WebProxyLANPrefixes(),
		CountryCIDRs: webProxyCountryCIDRs,
		FWGroup:      WebProxyFWGroupCIDRs(configDir),
		Cloudflare:   webProxyCloudflare(),
		Bans:         bans,
		Reputation:   webProxyReputation(),
	}
	needForm := false
	for _, h := range c.Hosts {
		if h.Enabled && c.HostLoginPage(h) {
			needForm = true
		}
	}
	if needForm {
		env.AuthPortal = webProxyAuthPortal(info.IP)
		env.AuthKey, _ = WebProxyAuthKey(configDir)
	}
	r, err := webproxy.Render(c, env)
	if err != nil {
		return nil, err
	}
	if err := webProxyAddCertFiles(configDir, r); err != nil {
		return r.Warnings, err
	}
	// Outbound restriction follows the targets. Not fatal: an unsupported
	// network is reported as a warning.
	ups := make([]netip.AddrPort, 0, len(env.Upstreams))
	for _, u := range env.Upstreams {
		ups = append(ups, u)
	}
	if env.AuthPortal.IsValid() {
		ups = append(ups, env.AuthPortal) // the login page lives in the portal
	}
	var gw netip.Addr
	if ct, err := netip.ParseAddr(info.IP); err == nil {
		gw, _ = webProxyHostAddrFor(ct)
	}
	if err := WebProxyApplyACL(ups, gw); err != nil {
		r.Warnings = append(r.Warnings, "outbound restriction: "+err.Error())
	}
	logFn("Applying the proxy configuration…")
	if err := WebProxyApply(configDir, r); err != nil {
		return r.Warnings, err
	}
	r.Warnings = append(r.Warnings, listenWarn...)
	logFn("Proxy configuration is live.")
	if err := WebProxySyncLocalDNS(configDir); err != nil {
		r.Warnings = append(r.Warnings, "local DNS: "+err.Error())
	}
	return r.Warnings, nil
}

// WebProxyReadCert returns a stored certificate's leaf (nil when absent).
func WebProxyReadCert(configDir, name string) *x509.Certificate {
	if strings.ContainsAny(name, "/\\") {
		return nil
	}
	return readLeaf(filepath.Join(WebProxyCertDir(configDir), name+".crt"))
}

// WebProxyCountryOf is the ISO country of an address ("" when unknown).
func WebProxyCountryOf(a netip.Addr) string {
	if r := SDNGeo(); r != nil {
		return r.Lookup(a).CountryCode
	}
	return ""
}

// WebProxyInstanceTarget is a running VM/container the picker can offer.
type WebProxyInstanceTarget struct {
	Name string
	IP   string
}

// WebProxyInstanceTargets lists running instances with an address
// (portal-owned system instances excluded).
func WebProxyInstanceTargets() []WebProxyInstanceTarget {
	out, err := exec.Command("incus", "query", "/1.0/instances?recursion=2").Output()
	if err != nil {
		return nil
	}
	var insts []struct {
		Name   string            `json:"name"`
		Status string            `json:"status"`
		Config map[string]string `json:"config"`
		State  *struct {
			Network map[string]lxdStateNetwork `json:"network"`
		} `json:"state"`
	}
	if json.Unmarshal(out, &insts) != nil {
		return nil
	}
	var res []WebProxyInstanceTarget
	for _, in := range insts {
		if in.Status != "Running" || IsSystemInstance(in.Config) || in.State == nil {
			continue
		}
		ip := ""
		for _, ifn := range []string{"eth0", "enp5s0", "ens3"} {
			if n, ok := in.State.Network[ifn]; ok {
				for _, a := range n.Addresses {
					if a.Family == "inet" && a.Scope == "global" {
						ip = a.Address
						break
					}
				}
			}
			if ip != "" {
				break
			}
		}
		if ip == "" {
			if a, ok := webProxyInstanceIP(in.Name); ok {
				ip = a.String()
			}
		}
		if ip != "" {
			res = append(res, WebProxyInstanceTarget{Name: in.Name, IP: ip})
		}
	}
	return res
}

var wpWatchOnce sync.Once

// wpGeoConfigDir is the portal config dir, for the location-database hook.
var wpGeoConfigDir atomic.Value // string

// webProxyGeoUpdated renders the proxy again after the location databases
// were refreshed, so the country lists nginx enforces come from the same
// data the access log is labelled with. Only when the proxy is running and
// an access group uses a country.
func webProxyGeoUpdated() {
	dir, _ := wpGeoConfigDir.Load().(string)
	if dir == "" {
		return
	}
	c, err := webproxy.Load(dir)
	if err != nil || !c.Enabled || LoadWebProxyState(dir).UserStopped {
		return
	}
	uses := false
	for _, g := range c.Groups {
		for _, e := range g.Entries {
			if e.Match.Kind == webproxy.MatchCountry {
				uses = true
			}
		}
	}
	if !uses {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	if _, err := WebProxySync(ctx, dir, nil); err != nil {
		log.Printf("[webproxy] country lists after location update: %v", err)
	}
}

// webProxyHealthy reports whether the live proxy looks right.
func webProxyHealthy() (bool, string) {
	st := WebProxyStatusNow()
	switch {
	case !st.Exists:
		return false, "the proxy container is missing"
	case !st.Running:
		return false, "the proxy container is stopped"
	case !st.NginxActive:
		return false, "nginx is not running in the proxy container"
	}
	return true, ""
}

// webProxyRemoveLeftover deletes the container of a disabled Web Proxy:
// versions before 6.12.24 only stopped it, and a deletion can fail.
func webProxyRemoveLeftover(configDir string) {
	c, err := webproxy.Load(configDir)
	if err != nil || c.Enabled {
		return
	}
	if _, err := os.Stat(webproxy.Path(configDir)); err != nil {
		return
	}
	if info := webProxyInfo(); !info.Exists || !info.IsOurs {
		return
	}
	if _, err := WebProxySync(context.Background(), configDir, nil); err != nil {
		log.Printf("[webproxy] removing the container of the disabled Web Proxy: %v", err)
		return
	}
	log.Printf("[webproxy] the Web Proxy is disabled: its container was removed")
}

// StartWebProxyWatchdog re-creates / restarts the proxy from the saved
// configuration when it is enabled but not serving (deleted by hand, broken
// by an update, lost in a restore…). Checks 1 minute after start, then every
// 5 minutes. Every repair is logged.
func StartWebProxyWatchdog(configDir string) {
	wpGeoConfigDir.Store(configDir)
	wpWatchOnce.Do(func() {
		go func() {
			time.Sleep(time.Minute)
			first, id := true, WebProxyBuildID()
			for {
				webProxyRemoveLeftover(configDir)
				if c, err := webproxy.Load(configDir); err == nil && c.Enabled && !LoadWebProxyState(configDir).UserStopped {
					if err := WebProxySyncLocalDNS(configDir); err != nil {
						log.Printf("[webproxy] local DNS: %v", err)
					}
					ok, why := webProxyHealthy()
					// After a portal upgrade: render the live configuration
					// again once (new nginx settings take effect without a save).
					if st := LoadWebProxyState(configDir); first && ok && st.Gen != "" && id != "" && st.RenderedBy != id {
						log.Printf("[webproxy] portal updated: refreshing the proxy configuration")
						ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
						if _, err := WebProxySync(ctx, configDir, nil); err != nil {
							log.Printf("[webproxy] refresh after update failed: %v", err)
						}
						cancel()
					}
					first = false
					if !ok {
						log.Printf("[webproxy] %s: repairing", why)
						ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
						if _, err := WebProxySync(ctx, configDir, nil); err != nil {
							log.Printf("[webproxy] repair failed: %v", err)
						} else {
							log.Printf("[webproxy] repaired")
						}
						cancel()
					}
				}
				time.Sleep(5 * time.Minute)
			}
		}()
	})
}

// WebProxySetStatsPool keeps the access logs and the shared location
// databases on <pool>/znas-webproxy (a dataset of their own: quota-able,
// excluded from snapshots of the user's data). Returns its mountpoint.
func WebProxySetStatsPool(pool string) (string, error) {
	return servicePoolDataset(pool, "znas-webproxy")
}

// webProxyUpdateCloudflare refreshes Cloudflare's edge ranges (used only for
// domains behind Cloudflare's proxy) into the reputation folder, next to but
// separate from the reputation lists. A download with fewer ranges than a
// sane minimum keeps the previous copy.
func webProxyUpdateCloudflare(now time.Time) (changed bool, err error) {
	rd := RepDirInUse()
	if rd == "" {
		return false, nil
	}
	if err := os.MkdirAll(rd, 0755); err != nil {
		return false, err
	}
	for _, src := range []struct {
		url, file string
		min       int
	}{
		{"https://www.cloudflare.com/ips-v4", "cloudflare-v4.txt", 10},
		{"https://www.cloudflare.com/ips-v6", "cloudflare-v6.txt", 4},
	} {
		dst := filepath.Join(rd, src.file)
		if fi, err := os.Stat(dst); err == nil && now.Sub(fi.ModTime()) < 20*time.Hour {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		req, _ := http.NewRequestWithContext(ctx, "GET", src.url, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			cancel()
			return changed, err
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()
		cancel()
		if resp.StatusCode != 200 {
			return changed, fmt.Errorf("%s: HTTP %d", src.url, resp.StatusCode)
		}
		var keep []string
		for _, l := range strings.Fields(string(b)) {
			if p, err := netip.ParsePrefix(l); err == nil {
				keep = append(keep, p.Masked().String())
			}
		}
		if len(keep) < src.min {
			return changed, fmt.Errorf("%s: only %d ranges, keeping the previous list", src.url, len(keep))
		}
		if err := writeFileAtomic(dst, []byte(strings.Join(keep, "\n")+"\n"), 0644); err != nil {
			return changed, err
		}
		changed = true
	}
	return changed, nil
}

// webProxyNeedsCloudflare reports whether a domain is behind Cloudflare.
func webProxyNeedsCloudflare(c *webproxy.Config) bool {
	for _, d := range c.Domains {
		if d.BehindCloudflare {
			return true
		}
	}
	return false
}

// WebProxyFWGroup is a Firewall group offered in access groups.
type WebProxyFWGroup struct {
	ID      string `json:"id"` // host group id, or "auto:<id>" for an auto group
	Name    string `json:"name"`
	Entries int    `json:"entries"`
}

// WebProxyFWGroups lists the Firewall's host groups and available auto
// groups (empty when the Firewall was never configured).
func WebProxyFWGroups(configDir string) []WebProxyFWGroup {
	var out []WebProxyFWGroup
	if c, err := (sdn.Store{Dir: configDir}).LoadConfirmed(); err == nil && c != nil {
		for _, g := range c.Groups {
			if g.Kind == "hosts" {
				out = append(out, WebProxyFWGroup{ID: g.ID, Name: g.Name, Entries: len(g.Members)})
			}
		}
	}
	for _, a := range SDNAutoGroups(configDir) {
		if a.Source == "webproxy" {
			continue // the proxy applies its own bans already
		}
		if a.Available || a.Cached {
			out = append(out, WebProxyFWGroup{ID: "auto:" + a.ID, Name: a.Name, Entries: a.Entries})
		}
	}
	return out
}

// WebProxyFWGroupCIDRs resolves a Firewall group for access groups.
func WebProxyFWGroupCIDRs(configDir string) func(string) ([]netip.Prefix, error) {
	return func(id string) ([]netip.Prefix, error) {
		var raw []string
		if a, ok := strings.CutPrefix(id, "auto:"); ok {
			var err error
			if raw, err = SDNAutoGroupCIDRsFunc(configDir)(a); err != nil {
				return nil, nil // not downloaded yet: matches nobody (warned in the UI)
			}
		} else {
			c, err := (sdn.Store{Dir: configDir}).LoadConfirmed()
			if err != nil || c == nil {
				return nil, nil
			}
			for _, g := range c.Groups {
				if g.ID == id && g.Kind == "hosts" {
					raw = g.Members
				}
			}
		}
		var out []netip.Prefix
		for _, m := range raw {
			m = strings.TrimSpace(m)
			if p, err := netip.ParsePrefix(m); err == nil {
				out = append(out, p.Masked())
			} else if a, err := netip.ParseAddr(m); err == nil {
				out = append(out, netip.PrefixFrom(a, a.BitLen()))
			}
		}
		return out, nil
	}
}
