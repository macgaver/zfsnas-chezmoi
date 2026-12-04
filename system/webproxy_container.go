package system

// The znas-proxy container (Web Proxy release, phase 2).
//
// nginx runs in a dedicated, unprivileged Incus container that the portal
// owns completely: it is created, configured and — when anything looks wrong
// — rebuilt from scratch by this file. Nothing inside it needs backing up:
// its configuration is generated (internal/webproxy) and pushed in, its
// certificates are pushed in (phase 3), and its access log is written to a
// host directory share the portal reads (phase 7).
//
// Apply sequence for a new configuration generation:
//
//	render → tar → push into /etc/nginx/znas.d/<gen>/ → nginx -t on that dir
//	→ swap the /etc/nginx/znas symlink → reload → self-test request
//	→ on any failure: swap back to the previous generation and reload.

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"zfsnas/internal/webproxy"
)

const (
	WebProxyInstance   = "znas-proxy"
	webProxyImage      = "images:debian/13"
	webProxySystemKey  = "user.zfsnas.system"
	webProxySystemVal  = "webproxy"
	webProxyReadyKey   = "user.zfsnas.webproxy_ready" // set once nginx is installed
	webProxyLogDevice  = "znas-logs"
	webProxyKeepGens   = 3
	webProxyDefaultCPU = 1
	webProxyDefaultMem = 256 // MiB
)

// webProxyMu serialises everything that changes the container: one apply,
// create or rebuild at a time.
var webProxyMu sync.Mutex

// WebProxyState is what the portal remembers about the container (host side,
// config/webproxy/state.json).
type WebProxyState struct {
	Gen         string    `json:"gen"`                  // live generation
	PrevGen     string    `json:"prev_gen,omitempty"`   // last good one before it
	AppliedAt   time.Time `json:"applied_at,omitempty"` //
	LastError   string    `json:"last_error,omitempty"` // last failed apply, for the status card
	LastErrorAt time.Time `json:"last_error_at,omitempty"`
	Warnings    []string  `json:"warnings,omitempty"` // from the last render

	// Stopped from the Web Proxy page: the watchdog and configuration
	// changes leave it stopped until the user starts it again.
	UserStopped bool `json:"user_stopped,omitempty"`

	// RenderedBy: the portal build that rendered the live generation. A
	// different build (an upgrade) renders it again once, so a change in
	// the generated nginx configuration reaches the proxy without a save.
	RenderedBy string `json:"rendered_by,omitempty"`

	// Last package update of the container (nightly or "Update now").
	UpdatedAt     time.Time `json:"updated_at,omitempty"`
	UpdateSummary string    `json:"update_summary,omitempty"` // "nginx 1.26.3-3 → 1.26.3-3+deb13u1, 4 packages"
	UpdateError   string    `json:"update_error,omitempty"`
}

func webProxyStatePath(configDir string) string {
	return filepath.Join(webproxy.Dir(configDir), "state.json")
}

// LoadWebProxyState reads the state (zero value when absent).
func LoadWebProxyState(configDir string) WebProxyState {
	var s WebProxyState
	if b, err := os.ReadFile(webProxyStatePath(configDir)); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

func saveWebProxyState(configDir string, s WebProxyState) error {
	b, _ := json.MarshalIndent(s, "", "  ")
	if err := os.MkdirAll(webproxy.Dir(configDir), 0700); err != nil {
		return err
	}
	tmp := webProxyStatePath(configDir) + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, webProxyStatePath(configDir))
}

// ── Instance facts ────────────────────────────────────────────────────────

type webProxyInstanceInfo struct {
	Exists  bool
	Running bool
	Ready   bool   // bootstrap (nginx install) completed
	IsOurs  bool   // carries user.zfsnas.system=webproxy
	IP      string // container IPv4 on eth0
}

var webProxyIncus = func(args ...string) ([]byte, error) {
	cmd := exec.Command("incus", args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return out.Bytes(), errors.New(msg)
	}
	return out.Bytes(), nil
}

func webProxyInfo() webProxyInstanceInfo {
	out, err := webProxyIncus("query", "/1.0/instances/"+WebProxyInstance+"?recursion=1")
	if err != nil {
		return webProxyInstanceInfo{}
	}
	var inst struct {
		Status string            `json:"status"`
		Config map[string]string `json:"config"`
		State  struct {
			Network map[string]lxdStateNetwork `json:"network"`
		} `json:"state"`
	}
	if json.Unmarshal(out, &inst) != nil {
		return webProxyInstanceInfo{}
	}
	info := webProxyInstanceInfo{Exists: true, Running: inst.Status == "Running",
		IsOurs: inst.Config[webProxySystemKey] == webProxySystemVal, Ready: inst.Config[webProxyReadyKey] == "1"}
	if n, ok := inst.State.Network["eth0"]; ok {
		for _, a := range n.Addresses {
			if a.Family == "inet" && a.Scope == "global" {
				info.IP = a.Address
				break
			}
		}
	}
	return info
}

// IsSystemInstance reports whether an instance is portal-owned
// infrastructure (the Web Proxy container) that Compute must not edit or
// delete. Used by the Compute guards.
func IsSystemInstance(config map[string]string) bool {
	return config[webProxySystemKey] != ""
}

// IsSystemInstanceName reports whether the named instance is portal-owned
// infrastructure. Only names the portal uses for such instances are looked
// up, so ordinary instances cost no Incus query.
func IsSystemInstanceName(name string) bool {
	if name != WebProxyInstance {
		return false
	}
	return webProxyInfo().IsOurs
}

// ── Creation ──────────────────────────────────────────────────────────────

// WebProxyCreateOptions are the container settings.
type WebProxyCreateOptions struct {
	CPU      int
	MemoryMB int
	LogDir   string // host directory shared as /var/log/znas-proxy ("" = keep logs inside)
}

// webProxyBootstrap runs inside the fresh container (Debian 13). It installs
// nginx and security-only automatic updates, removes the stock site, and
// points nginx.conf at the generation symlink.
const webProxyBootstrap = `set -e
export DEBIAN_FRONTEND=noninteractive
for i in $(seq 1 60); do ip route | grep -q default && break; sleep 1; done
# DNS can come up after the route: wait for it, then retry apt a few times.
for i in $(seq 1 60); do getent hosts deb.debian.org >/dev/null 2>&1 && break; sleep 1; done
ok=0
for try in 1 2 3 4; do
  if apt-get update -qq && apt-get install -y -qq --no-install-recommends nginx ca-certificates unattended-upgrades; then ok=1; break; fi
  sleep $((try * 5))
done
[ "$ok" = 1 ] || { echo "nginx could not be installed (no internet access from the container?)"; exit 1; }
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
rm -f /etc/nginx/sites-enabled/default
install -d -m 0755 /etc/nginx/znas.d /var/www/acme/.well-known/acme-challenge ` + webproxy.AccessLogDir + `
printf '# Managed by ZNAS: the real configuration is generated under /etc/nginx/znas.d/\ninclude /etc/nginx/znas/main.conf;\n' > /etc/nginx/nginx.conf.znas
systemctl enable nginx >/dev/null 2>&1 || true
`

// WebProxyCreate creates the container if it does not exist. It does not
// apply a configuration: call WebProxyApply next.
func WebProxyCreate(ctx context.Context, o WebProxyCreateOptions, logFn func(string)) error {
	if logFn == nil {
		logFn = func(string) {}
	}
	info := webProxyInfo()
	if info.Exists && !info.IsOurs {
		return fmt.Errorf("an instance named %s exists but was not made by the Web Proxy: rename or remove it first", WebProxyInstance)
	}
	if info.Exists && info.Ready {
		return nil
	}
	if info.Exists {
		// A previous creation stopped half way (no internet, power cut…):
		// the bootstrap is idempotent, run it again.
		_, _ = webProxyIncus("config", "set", WebProxyInstance, "security.nesting=true")
		if info.Running {
			_, _ = webProxyIncus("restart", WebProxyInstance)
		} else if _, err := webProxyIncus("start", WebProxyInstance); err != nil {
			return fmt.Errorf("start %s: %w", WebProxyInstance, err)
		}
		return webProxyBootstrapRun(ctx, logFn)
	}
	if o.CPU <= 0 {
		o.CPU = webProxyDefaultCPU
	}
	if o.MemoryMB <= 0 {
		o.MemoryMB = webProxyDefaultMem
	}
	logFn("Creating the proxy container (Debian 13)…")
	args := []string{"launch", webProxyImage, WebProxyInstance,
		"-c", webProxySystemKey + "=" + webProxySystemVal,
		"-c", "security.privileged=false",
		// Nesting is required by the Debian 13 base: on hosts with a recent
		// AppArmor (Ubuntu 24.04+), systemd 257 cannot start its sandboxed
		// services (networkd, resolved) in a container without it — the
		// container comes up with no network or DNS. It stays unprivileged
		// (user-namespaced root); nesting only lets it create namespaces of
		// its own, which is what Proxmox enables by default too.
		"-c", "security.nesting=true",
		"-c", "boot.autostart=true",
		"-c", "boot.autostart.priority=90",
		"-c", fmt.Sprintf("limits.cpu=%d", o.CPU),
		"-c", fmt.Sprintf("limits.memory=%dMiB", o.MemoryMB),
		"-c", "user.zfsnas.tags=system",
	}
	if _, err := webProxyIncus(args...); err != nil {
		return fmt.Errorf("create %s: %w", WebProxyInstance, err)
	}
	_, _ = webProxyIncus("config", "set", WebProxyInstance, "image.description=ZNAS Web Proxy (managed, do not edit)")

	if o.LogDir != "" {
		if err := os.MkdirAll(o.LogDir, 0755); err != nil {
			return fmt.Errorf("log directory: %w", err)
		}
		if _, err := webProxyIncus("config", "device", "add", WebProxyInstance, webProxyLogDevice, "disk",
			"source="+o.LogDir, "path="+webproxy.AccessLogDir, "shift=true"); err != nil {
			return fmt.Errorf("attach log directory: %w", err)
		}
	}

	return webProxyBootstrapRun(ctx, logFn)
}

func webProxyBootstrapRun(ctx context.Context, logFn func(string)) error {
	logFn("Installing nginx (security updates applied automatically)…")
	ctx2, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx2, "incus", "exec", WebProxyInstance, "--", "sh", "-c", webProxyBootstrap)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("install nginx: %s", wpTail(string(out), 4))
	}
	if _, err := webProxyIncus("config", "set", WebProxyInstance, webProxyReadyKey+"=1"); err != nil {
		return err
	}
	logFn("Proxy container ready.")
	return nil
}

// WebProxyDestroy removes the container (Rebuild = Destroy + Create + Apply).
// Logs live on the host share and survive.
func WebProxyDestroy() error {
	info := webProxyInfo()
	if !info.Exists {
		return nil
	}
	if !info.IsOurs {
		return fmt.Errorf("%s was not made by the Web Proxy: refusing to delete it", WebProxyInstance)
	}
	MarkUserInitiatedStop(WebProxyInstance)
	_, err := webProxyIncus("delete", "--force", WebProxyInstance)
	return err
}

// ── Networking ────────────────────────────────────────────────────────────

// WebProxyPublishPorts makes 80/443 reachable from outside the host when the
// container sits on a NAT network: NAT-mode proxy devices (DNAT) on the
// host's address. NAT mode is required — the default (forkproxy) mode would
// replace every visitor's address with the host's and break access groups
// and the access report. On a bridged LAN network the container has its own
// address and nothing is needed (the router forwards to it).
func WebProxyPublishPorts(pubs []wpPub) error {
	// NAT-mode proxies need a static address on the NIC. eth0 normally
	// comes from the default profile, whose devices can only be changed on
	// the instance through an override: pin the current address that way.
	if ip := webProxyInfo().IP; ip != "" {
		if cur, err := webProxyIncus("config", "device", "get", WebProxyInstance, "eth0", "ipv4.address"); err != nil || strings.TrimSpace(string(cur)) == "" {
			if _, err := webProxyIncus("config", "device", "override", WebProxyInstance, "eth0", "ipv4.address="+ip); err != nil {
				if _, err2 := webProxyIncus("config", "device", "set", WebProxyInstance, "eth0", "ipv4.address="+ip); err2 != nil {
					return fmt.Errorf("pin the proxy container's address %s: %v", ip, err)
				}
			}
		}
	} else if err := ensureNICStaticIPv4(WebProxyInstance, "eth0", ""); err != nil {
		return err
	}
	// One device per address and port: znas-pub-<port> for the first
	// address (the names earlier versions used), znas-pub-<port>-<n> after.
	type dev struct{ listen, connect string }
	want := map[string]dev{}
	idx := map[int]int{}
	for _, p := range pubs {
		name := fmt.Sprintf("znas-pub-%d", p.HostPort)
		if n := idx[p.HostPort]; n > 0 {
			name = fmt.Sprintf("znas-pub-%d-%d", p.HostPort, n)
		}
		idx[p.HostPort]++
		want[name] = dev{fmt.Sprintf("tcp:%s:%d", p.IP, p.HostPort), fmt.Sprintf("tcp:0.0.0.0:%d", p.CtPort)}
	}
	for _, d := range webProxyPubDevices() {
		if _, ok := want[d]; !ok {
			_, _ = webProxyIncus("config", "device", "remove", WebProxyInstance, d)
		}
	}
	names := make([]string, 0, len(want))
	for n := range want {
		names = append(names, n)
	}
	sort.Strings(names)
	var errs []string
	for _, n := range names {
		d := want[n]
		if cur, err := webProxyIncus("config", "device", "get", WebProxyInstance, n, "listen"); err == nil && strings.TrimSpace(string(cur)) == d.listen {
			if c2, err := webProxyIncus("config", "device", "get", WebProxyInstance, n, "connect"); err == nil && strings.TrimSpace(string(c2)) == d.connect {
				continue // already so: no gap for visitors
			}
		}
		_, _ = webProxyIncus("config", "device", "remove", WebProxyInstance, n)
		if _, err := webProxyIncus("config", "device", "add", WebProxyInstance, n, "proxy",
			"listen="+d.listen, "connect="+d.connect, "nat=true"); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", strings.TrimPrefix(d.listen, "tcp:"), err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("could not listen on %s", strings.Join(errs, "; "))
	}
	return nil
}

// webProxyPubDevices lists the container's port devices (znas-pub-*).
func webProxyPubDevices() []string {
	out, err := webProxyIncus("config", "device", "list", WebProxyInstance)
	if err != nil {
		return nil
	}
	var devs []string
	for _, l := range strings.Fields(string(out)) {
		if strings.HasPrefix(l, "znas-pub-") {
			devs = append(devs, l)
		}
	}
	return devs
}

// webProxyOnNATNetwork reports whether the container's eth0 is on an
// Incus-managed bridge doing NAT (its address is private to the host), as
// opposed to a bridge onto the LAN where it has an address of its own.
func webProxyOnNATNetwork() bool {
	out, err := webProxyIncus("query", "/1.0/instances/"+WebProxyInstance)
	if err != nil {
		return false
	}
	var inst struct {
		ExpandedDevices map[string]map[string]string `json:"expanded_devices"`
	}
	if json.Unmarshal(out, &inst) != nil {
		return false
	}
	nic := inst.ExpandedDevices["eth0"]
	if nic == nil || nic["network"] == "" {
		return false // parent=… bridged/macvlan: on the LAN
	}
	out, err = webProxyIncus("query", "/1.0/networks/"+nic["network"])
	if err != nil {
		return false
	}
	var n struct {
		Managed bool              `json:"managed"`
		Config  map[string]string `json:"config"`
	}
	if json.Unmarshal(out, &n) != nil {
		return false
	}
	return n.Managed && n.Config["ipv4.nat"] == "true"
}

// WebProxyUnpublishPorts removes the host port devices.
func WebProxyUnpublishPorts() {
	for _, dev := range webProxyPubDevices() {
		_, _ = webProxyIncus("config", "device", "remove", WebProxyInstance, dev)
	}
}

// ── Apply ─────────────────────────────────────────────────────────────────

// WebProxyNewGen names a new generation.
func WebProxyNewGen(now time.Time) string {
	return "g" + now.UTC().Format("20060102-150405") + fmt.Sprintf("-%03d", now.Nanosecond()/1e6)
}

// webProxyTar packs a rendered generation (paths relative to its root).
func webProxyTar(files map[string]string) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	dirs := map[string]bool{}
	for _, p := range paths {
		if strings.Contains(p, "..") || strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("bad path in generation: %q", p)
		}
		if d := filepath.Dir(p); d != "." && !dirs[d] {
			dirs[d] = true
			dmode := int64(0755)
			if d == "certs" {
				dmode = 0700
			}
			if err := tw.WriteHeader(&tar.Header{Name: d + "/", Typeflag: tar.TypeDir, Mode: dmode}); err != nil {
				return nil, err
			}
		}
		mode := int64(0644)
		switch {
		case strings.HasPrefix(p, "auth/"):
			mode = 0640 // htpasswd: root:www-data (fixed below)
		case strings.HasPrefix(p, "certs/"):
			mode = 0600 // private keys: root only (nginx reads them as root)
		}
		if err := tw.WriteHeader(&tar.Header{Name: p, Mode: mode, Size: int64(len(files[p])), ModTime: time.Unix(0, 0)}); err != nil {
			return nil, err
		}
		if _, err := io.WriteString(tw, files[p]); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func webProxyExec(stdin []byte, script string, args ...string) (string, error) {
	full := append([]string{"exec", WebProxyInstance, "--", "sh", "-c", script, "sh"}, args...)
	cmd := exec.Command("incus", full...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// webProxySelfTest asks the live nginx for its health page through the
// container's address.
var webProxySelfTest = func(ip string) error {
	if ip == "" {
		return errors.New("the proxy container has no address")
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		Proxy:       nil,
	}}
	req, _ := http.NewRequest("GET", "http://"+net.JoinHostPort(ip, "80")+"/znas-health", nil)
	req.Host = webproxy.ProbeHostname
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	if resp.StatusCode != 200 || strings.TrimSpace(string(b)) != "ok" {
		return fmt.Errorf("health check answered %d %q", resp.StatusCode, string(b))
	}
	return nil
}

// WebProxyApply pushes a rendered generation and makes it live, or leaves
// the previous one live and returns why not.
func WebProxyApply(configDir string, r *webproxy.Rendered) error {
	webProxyMu.Lock()
	defer webProxyMu.Unlock()
	st := LoadWebProxyState(configDir)
	err := webProxyApplyLocked(r, st.Gen)
	if err != nil {
		st.LastError, st.LastErrorAt = err.Error(), time.Now()
		_ = saveWebProxyState(configDir, st)
		return err
	}
	if st.Gen != r.Gen {
		st.PrevGen = st.Gen
	}
	st.Gen, st.AppliedAt, st.LastError, st.LastErrorAt, st.Warnings = r.Gen, time.Now(), "", time.Time{}, r.Warnings
	st.RenderedBy = WebProxyBuildID()
	return saveWebProxyState(configDir, st)
}

var (
	wpBuildOnce sync.Once
	wpBuildID   string
)

// WebProxyBuildID identifies this portal binary (SHA-256 of the executable,
// shortened): the version number alone does not change on every build.
func WebProxyBuildID() string {
	wpBuildOnce.Do(func() {
		exe, err := os.Executable()
		if err != nil {
			return
		}
		f, err := os.Open(exe)
		if err != nil {
			return
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err == nil {
			wpBuildID = hex.EncodeToString(h.Sum(nil))[:16]
		}
	})
	return wpBuildID
}

func webProxyApplyLocked(r *webproxy.Rendered, liveGen string) error {
	info := webProxyInfo()
	if !info.Exists || !info.IsOurs {
		return errors.New("the proxy container does not exist")
	}
	if !info.Running {
		if _, err := webProxyIncus("start", WebProxyInstance); err != nil {
			return fmt.Errorf("start proxy container: %w", err)
		}
		info = webProxyInfo()
	}
	tb, err := webProxyTar(r.Files)
	if err != nil {
		return err
	}
	root := webproxy.NginxGenRoot + "/" + r.Gen
	// 1. Unpack into a fresh generation directory.
	if out, err := webProxyExec(tb, `set -e; rm -rf "$1"; mkdir -p "$1"; tar -x -C "$1"; if [ -d "$1/auth" ]; then chown -R root:www-data "$1/auth"; chmod 0750 "$1/auth"; fi`, root); err != nil {
		return fmt.Errorf("push configuration: %s", wpTail(out, 6))
	}
	// 2. Test it without touching the live one.
	if out, err := webProxyExec(nil, `nginx -t -q -c "$1/main.conf" 2>&1`, root); err != nil {
		_, _ = webProxyExec(nil, `rm -rf "$1"`, root)
		return fmt.Errorf("nginx refused the new configuration: %s", wpTail(out, 6))
	}
	// 3. Swap and reload. The first apply also activates nginx.conf.
	swap := `set -e
ln -sfn "$1" /etc/nginx/znas.new && mv -Tf /etc/nginx/znas.new /etc/nginx/znas
if [ -f /etc/nginx/nginx.conf.znas ]; then mv -f /etc/nginx/nginx.conf.znas /etc/nginx/nginx.conf; fi
if systemctl is-active -q nginx; then systemctl reload nginx; else systemctl restart nginx; fi`
	if out, err := webProxyExec(nil, swap, root); err != nil {
		webProxyRollback(liveGen)
		return fmt.Errorf("reload nginx: %s", wpTail(out, 6))
	}
	// 4. It must answer. Reload is asynchronous: give the workers a moment.
	var testErr error
	for i := 0; i < 10; i++ {
		time.Sleep(300 * time.Millisecond)
		if testErr = webProxySelfTest(info.IP); testErr == nil {
			break
		}
	}
	if testErr != nil {
		webProxyRollback(liveGen)
		return fmt.Errorf("the new configuration did not answer (%v): previous one restored", testErr)
	}
	// 5. Prune old generations (keep the newest few, always the live one).
	_, _ = webProxyExec(nil, `cd /etc/nginx/znas.d && ls -1d g* 2>/dev/null | sort -r | tail -n +$(($2+1)) | while read d; do [ "$d" = "$1" ] || rm -rf "$d"; done`,
		r.Gen, fmt.Sprint(webProxyKeepGens))
	return nil
}

// webProxyRollback re-points nginx at the previous live generation.
func webProxyRollback(prevGen string) {
	if prevGen == "" {
		return
	}
	_, _ = webProxyExec(nil, `set -e; [ -d "$1" ] || exit 0
ln -sfn "$1" /etc/nginx/znas.new && mv -Tf /etc/nginx/znas.new /etc/nginx/znas
systemctl reload nginx`, webproxy.NginxGenRoot+"/"+prevGen)
}

// WebProxyContainerIP is the container's current IPv4 ("" when unknown).
func WebProxyContainerIP() string { return webProxyInfo().IP }

// WebProxyContainerStatus is shown on the Web Proxy status card.
type WebProxyContainerStatus struct {
	Exists       bool   `json:"exists"`
	Running      bool   `json:"running"`
	IP           string `json:"ip,omitempty"`
	NginxVersion string `json:"nginx_version,omitempty"`
	NginxActive  bool   `json:"nginx_active"`
	NginxPackage string `json:"nginx_package,omitempty"` // Debian package version, e.g. 1.26.3-3+deb13u1
}

// WebProxyStatusNow probes the container.
func WebProxyStatusNow() WebProxyContainerStatus {
	info := webProxyInfo()
	s := WebProxyContainerStatus{Exists: info.Exists && info.IsOurs, Running: info.Running, IP: info.IP}
	if s.Exists && s.Running {
		if out, err := webProxyExec(nil, `nginx -v 2>&1; systemctl is-active nginx; dpkg-query -W -f='pkg:${Version}\n' nginx 2>/dev/null`); err == nil || out != "" {
			for _, l := range strings.Split(out, "\n") {
				l = strings.TrimSpace(l)
				if strings.HasPrefix(l, "nginx version:") {
					s.NginxVersion = strings.TrimSpace(strings.TrimPrefix(l, "nginx version:"))
				}
				if strings.HasPrefix(l, "pkg:") {
					s.NginxPackage = strings.TrimPrefix(l, "pkg:")
				}
				if l == "active" {
					s.NginxActive = true
				}
			}
		}
	}
	return s
}

// WebProxyLANPrefixes lists the box's own networks (host interfaces with a
// global address, plus Incus bridges): the "Home network" of access groups.
func WebProxyLANPrefixes() []netip.Prefix {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			p, err := netip.ParsePrefix(ipn.String())
			if err != nil {
				continue
			}
			addr := p.Addr()
			if addr.IsLinkLocalUnicast() || addr.IsLoopback() || !isPrivateOrULA(addr) {
				continue
			}
			out = append(out, p.Masked())
		}
	}
	return out
}

// isPrivateOrULA: RFC1918, CGNAT shared space, IPv6 ULA. Public addresses on
// a host interface (a WAN) are not "home".
func isPrivateOrULA(a netip.Addr) bool {
	if a.IsPrivate() {
		return true
	}
	return netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// wpTail is the end of a command's output, for error messages.
func wpTail(s string, n int) string {
	return lastLines(strings.Split(strings.TrimSpace(s), "\n"), n)
}

// ── Outbound restriction (Incus network ACL) ─────────────────────────────

// webProxyACLName is the Incus network ACL guarding the container.
const webProxyACLName = "znas-proxy"

// webProxyACLRules builds the ACL. Incus does not evaluate rules in the
// order written — every reject beats every allow — so the policy is written
// with allow rules only, and anything unmatched is rejected by the NIC's
// default action. Ingress: web ports from anywhere. Egress: the configured
// targets, DNS and DHCP to the host, and web ports to the PUBLIC internet only
// (Debian security updates come from a CDN whose addresses change, so they
// cannot be listed). Nothing else on a private or local network is
// reachable: a compromised nginx cannot probe the LAN.
func webProxyACLRules(upstreams []netip.AddrPort, gateway netip.Addr) (ingress, egress []map[string]string) {
	ingress = []map[string]string{
		{"action": "allow", "protocol": "tcp", "destination_port": "80,443", "description": "web visitors"},
		{"action": "allow", "protocol": "icmp4", "description": "ping"},
	}
	seen := map[netip.AddrPort]bool{}
	sorted := append([]netip.AddrPort(nil), upstreams...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].String() < sorted[j].String() })
	for _, u := range sorted {
		if seen[u] || !u.IsValid() {
			continue
		}
		seen[u] = true
		egress = append(egress, map[string]string{"action": "allow", "protocol": "tcp",
			"destination": u.Addr().String(), "destination_port": fmt.Sprint(u.Port()), "description": "proxy target"})
	}
	if gateway.IsValid() {
		for _, proto := range []string{"udp", "tcp"} {
			egress = append(egress, map[string]string{"action": "allow", "protocol": proto,
				"destination": gateway.String(), "destination_port": "53", "description": "DNS"})
		}
		// DHCP lease renewal. Incus itself only lets through the first
		// request (from 0.0.0.0); the renewal goes to the host from the
		// leased address and the rebind is a broadcast from it. Without
		// these the lease runs out and the container loses its address.
		egress = append(egress, map[string]string{"action": "allow", "protocol": "udp",
			"destination": gateway.String() + ",255.255.255.255", "destination_port": "67", "description": "DHCP renewal"})
	}
	var public []string
	for _, p := range publicIPv4() {
		public = append(public, p.String())
	}
	public = append(public, "2000::/3") // IPv6 global unicast (excludes ULA, link-local)
	egress = append(egress, map[string]string{"action": "allow", "protocol": "tcp",
		"destination": strings.Join(public, ","), "destination_port": "80,443", "description": "internet web (security updates)"})
	return ingress, egress
}

// nonPublicIPv4 are the IPv4 ranges that are never "the internet".
var nonPublicIPv4 = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
}

// publicIPv4 is 0.0.0.0/0 minus nonPublicIPv4, as a minimal prefix list.
func publicIPv4() []netip.Prefix {
	out := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	for _, s := range nonPublicIPv4 {
		out = subtractPrefix(out, netip.MustParsePrefix(s))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr().Less(out[j].Addr()) })
	return out
}

// subtractPrefix removes cut from every prefix of set, splitting where needed.
func subtractPrefix(set []netip.Prefix, cut netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range set {
		switch {
		case !p.Overlaps(cut):
			out = append(out, p)
		case cut.Bits() <= p.Bits(): // cut covers p entirely
		default: // p strictly contains cut: split p in halves and recurse
			lo := netip.PrefixFrom(p.Addr(), p.Bits()+1)
			hiAddr := p.Addr().As4()
			bit := p.Bits()
			hiAddr[bit/8] |= 0x80 >> (bit % 8)
			hi := netip.PrefixFrom(netip.AddrFrom4(hiAddr), p.Bits()+1)
			out = append(out, subtractPrefix([]netip.Prefix{lo, hi}, cut)...)
		}
	}
	return out
}

// webProxyACLYAML renders an ACL in the format `incus network acl edit` reads.
func webProxyACLYAML(ingress, egress []map[string]string) string {
	var b strings.Builder
	b.WriteString("description: ZNAS Web Proxy (managed, do not edit)\n")
	write := func(name string, rules []map[string]string) {
		b.WriteString(name + ":\n")
		for _, r := range rules {
			b.WriteString("- state: enabled\n")
			keys := make([]string, 0, len(r))
			for k := range r {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(&b, "  %s: %q\n", k, r[k])
			}
		}
	}
	write("ingress", ingress)
	write("egress", egress)
	return b.String()
}

// WebProxyApplyACL installs/updates the ACL and attaches it to the
// container's NIC. Only possible on an Incus-managed network; on a bridge
// onto the LAN it returns errACLUnsupported (reported, not fatal).
func WebProxyApplyACL(upstreams []netip.AddrPort, gateway netip.Addr) error {
	if !webProxyOnNATNetwork() {
		return errACLUnsupported
	}
	if _, err := webProxyIncus("network", "acl", "show", webProxyACLName); err != nil {
		if _, err := webProxyIncus("network", "acl", "create", webProxyACLName); err != nil {
			return fmt.Errorf("create network ACL: %w", err)
		}
	}
	in, eg := webProxyACLRules(upstreams, gateway)
	cmd := exec.Command("incus", "network", "acl", "edit", webProxyACLName)
	cmd.Stdin = strings.NewReader(webProxyACLYAML(in, eg))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("update network ACL: %s", strings.TrimSpace(string(out)))
	}
	cur, _ := webProxyIncus("config", "device", "get", WebProxyInstance, "eth0", "security.acls")
	if strings.TrimSpace(string(cur)) != webProxyACLName {
		if _, err := webProxyIncus("config", "device", "set", WebProxyInstance, "eth0", "security.acls="+webProxyACLName); err != nil {
			if _, err2 := webProxyIncus("config", "device", "override", WebProxyInstance, "eth0", "security.acls="+webProxyACLName); err2 != nil {
				return fmt.Errorf("attach network ACL: %w", err)
			}
		}
	}
	return nil
}

var errACLUnsupported = errors.New("outbound restriction needs the proxy on an Incus-managed network; on a bridge onto the LAN it is not enforced")

// webProxyEnsureLogShare keeps the container's log share on the configured
// folder: the statistics folder can move (another pool) after the container
// was created. On a change nginx reopens its log in the new place.
func webProxyEnsureLogShare(logDir string) error {
	if logDir == "" {
		return nil
	}
	cur, err := webProxyIncus("config", "device", "get", WebProxyInstance, webProxyLogDevice, "source")
	if err == nil && strings.TrimSpace(string(cur)) == logDir {
		return nil
	}
	if err := os.MkdirAll(logDir, 0755); err != nil {
		return fmt.Errorf("log directory: %w", err)
	}
	_, _ = webProxyIncus("config", "device", "remove", WebProxyInstance, webProxyLogDevice)
	if _, err := webProxyIncus("config", "device", "add", WebProxyInstance, webProxyLogDevice, "disk",
		"source="+logDir, "path="+webproxy.AccessLogDir, "shift=true"); err != nil {
		return fmt.Errorf("attach the log folder: %w", err)
	}
	_, _ = webProxyExec(nil, `nginx -s reopen 2>/dev/null || true`)
	return nil
}
