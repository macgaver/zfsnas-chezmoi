package system

// Web Proxy maintenance: stop / start / restart from the Web Proxy page, and
// the nightly package update of the proxy container.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"
	"time"

	"zfsnas/internal/webproxy"
)

// wpOp is the start/stop/restart in progress ("" = none), shown on the
// Web Proxy page while it runs.
var (
	wpOpMu sync.Mutex
	wpOp   string
)

func setWebProxyOp(op string) func() {
	wpOpMu.Lock()
	wpOp = op
	wpOpMu.Unlock()
	return func() { wpOpMu.Lock(); wpOp = ""; wpOpMu.Unlock() }
}

// WebProxyOp returns "stopping", "starting", "restarting" or "".
func WebProxyOp() string {
	wpOpMu.Lock()
	defer wpOpMu.Unlock()
	return wpOp
}

// updateWebProxyState changes the saved state under the container lock (the
// same lock WebProxyApply holds while it rewrites the state).
func updateWebProxyState(configDir string, fn func(*WebProxyState)) error {
	webProxyMu.Lock()
	defer webProxyMu.Unlock()
	st := LoadWebProxyState(configDir)
	fn(&st)
	return saveWebProxyState(configDir, st)
}

// WebProxyClearUserStopped forgets a stop made from the page (enabling the
// feature again or rebuilding the proxy means "make it run").
func WebProxyClearUserStopped(configDir string) {
	if LoadWebProxyState(configDir).UserStopped {
		_ = updateWebProxyState(configDir, func(s *WebProxyState) { s.UserStopped = false })
		_, _ = webProxyIncus("config", "set", WebProxyInstance, "boot.autostart=true")
	}
}

// WebProxyStop stops the container and keeps it stopped: the watchdog, the
// configuration changes and a reboot of the host leave it alone until
// WebProxyStart.
func WebProxyStop(configDir string, logFn func(string)) error {
	defer setWebProxyOp("stopping")()
	info := webProxyInfo()
	if !info.Exists || !info.IsOurs {
		return errors.New("the proxy container does not exist")
	}
	if err := updateWebProxyState(configDir, func(s *WebProxyState) { s.UserStopped = true }); err != nil {
		return err
	}
	_, _ = webProxyIncus("config", "set", WebProxyInstance, "boot.autostart=false")
	if !info.Running {
		return nil
	}
	logFn("Stopping the proxy container…")
	MarkUserInitiatedStop(WebProxyInstance)
	if _, err := webProxyIncus("stop", WebProxyInstance); err != nil {
		return fmt.Errorf("stop %s: %w", WebProxyInstance, err)
	}
	logFn("The proxy is stopped. Web addresses do not answer until you start it.")
	return nil
}

// WebProxyStart starts the container again and re-applies the configuration
// (changes saved while it was stopped go live now).
func WebProxyStart(ctx context.Context, configDir string, logFn func(string)) ([]string, error) {
	defer setWebProxyOp("starting")()
	WebProxyClearUserStopped(configDir)
	logFn("Starting the proxy container…")
	return WebProxySync(ctx, configDir, logFn)
}

// WebProxyRestart restarts the container, then re-applies the configuration.
func WebProxyRestart(ctx context.Context, configDir string, logFn func(string)) ([]string, error) {
	defer setWebProxyOp("restarting")()
	WebProxyClearUserStopped(configDir)
	info := webProxyInfo()
	if info.Exists && info.IsOurs && info.Running {
		logFn("Restarting the proxy container…")
		MarkUserInitiatedStop(WebProxyInstance)
		if _, err := webProxyIncus("restart", WebProxyInstance); err != nil {
			return nil, fmt.Errorf("restart %s: %w", WebProxyInstance, err)
		}
		for i := 0; i < 30; i++ {
			if webProxyInfo().IP != "" {
				break
			}
			time.Sleep(time.Second)
		}
	}
	return WebProxySync(ctx, configDir, logFn)
}

// ── Package updates ───────────────────────────────────────────────────────

// webProxyUpdateScript upgrades every package of the container (nginx and
// what it links to, such as OpenSSL), keeping ZNAS's nginx.conf, then checks
// and reloads nginx. Prints "before:<v>", "after:<v>" and apt's summary line.
const webProxyUpdateScript = `set -e
export DEBIAN_FRONTEND=noninteractive
echo "before:$(dpkg-query -W -f='${Version}' nginx)"
ok=0
for try in 1 2 3; do
  if apt-get update -qq; then ok=1; break; fi
  sleep $((try * 10))
done
[ "$ok" = 1 ] || { echo "the package list could not be downloaded (no internet access from the container?)"; exit 1; }
apt-get -y -q -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef upgrade
apt-get -y -qq autoremove >/dev/null 2>&1 || true
apt-get -qq clean || true
echo "after:$(dpkg-query -W -f='${Version}' nginx)"
nginx -t -q
if systemctl is-active -q nginx; then systemctl reload nginx; else systemctl restart nginx; fi
`

var aptSummaryRe = regexp.MustCompile(`(?m)^(\d+) upgraded, (\d+) newly installed`)

// parseWebProxyUpdate turns the script's output into a one-line summary.
func parseWebProxyUpdate(out string) string {
	var before, after string
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if v, ok := strings.CutPrefix(l, "before:"); ok {
			before = v
		}
		if v, ok := strings.CutPrefix(l, "after:"); ok {
			after = v
		}
	}
	n := 0
	if m := aptSummaryRe.FindStringSubmatch(out); m != nil {
		var a, b int
		fmt.Sscan(m[1], &a)
		fmt.Sscan(m[2], &b)
		n = a + b
	}
	var parts []string
	switch {
	case before != "" && after != "" && before != after:
		parts = append(parts, "nginx "+before+" → "+after)
	case after != "":
		parts = append(parts, "nginx "+after+" (already up to date)")
	}
	switch n {
	case 0:
		parts = append(parts, "no package updated")
	case 1:
		parts = append(parts, "1 package updated")
	default:
		parts = append(parts, fmt.Sprintf("%d packages updated", n))
	}
	return strings.Join(parts, ", ")
}

var wpUpdateMu sync.Mutex

// WebProxyUpdate updates the container's packages now and records the
// result. The configuration lock is held: no apply runs meanwhile.
func WebProxyUpdate(ctx context.Context, configDir string, logFn func(string)) (string, error) {
	if !wpUpdateMu.TryLock() {
		return "", errors.New("an update is already running")
	}
	defer wpUpdateMu.Unlock()
	info := webProxyInfo()
	switch {
	case !info.Exists || !info.IsOurs:
		return "", errors.New("the proxy container does not exist")
	case !info.Running:
		return "", errors.New("the proxy is stopped: start it first")
	}
	logFn("Updating nginx and the proxy container's packages…")
	webProxyMu.Lock()
	out, err := webProxyExec(nil, webProxyUpdateScript)
	var testErr error
	if err == nil {
		for i := 0; i < 10; i++ {
			time.Sleep(300 * time.Millisecond)
			if testErr = webProxySelfTest(info.IP); testErr == nil {
				break
			}
		}
		if testErr != nil {
			_, _ = webProxyExec(nil, `systemctl restart nginx`)
			time.Sleep(time.Second)
			testErr = webProxySelfTest(info.IP)
		}
	}
	st := LoadWebProxyState(configDir)
	st.UpdatedAt = time.Now()
	switch {
	case err != nil:
		st.UpdateError = "update failed: " + wpTail(out, 3)
	case testErr != nil:
		st.UpdateError = fmt.Sprintf("updated, but the proxy does not answer: %v", testErr)
	default:
		st.UpdateError = ""
	}
	if err == nil {
		st.UpdateSummary = parseWebProxyUpdate(out)
	}
	_ = saveWebProxyState(configDir, st)
	webProxyMu.Unlock()
	if st.UpdateError != "" {
		return "", errors.New(st.UpdateError)
	}
	logFn(st.UpdateSummary)
	return st.UpdateSummary, nil
}

// webProxyUpdateDue: nightly, between 03:00 and 05:59 local time, once a day.
func webProxyUpdateDue(last, now time.Time) bool {
	h := now.Hour()
	return h >= 3 && h < 6 && now.Sub(last) >= 20*time.Hour
}

var wpUpdaterOnce sync.Once

// StartWebProxyUpdater runs the nightly update (Settings.NoAutoUpdate off,
// the default) while the proxy is enabled and running.
func StartWebProxyUpdater(configDir string) {
	wpUpdaterOnce.Do(func() {
		go func() {
			for {
				time.Sleep(15 * time.Minute)
				c, err := webproxy.Load(configDir)
				if err != nil || !c.Enabled || c.Settings.NoAutoUpdate {
					continue
				}
				st := LoadWebProxyState(configDir)
				if st.UserStopped || !webProxyUpdateDue(st.UpdatedAt, time.Now()) {
					continue
				}
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
				sum, err := WebProxyUpdate(ctx, configDir, func(string) {})
				cancel()
				if err != nil {
					log.Printf("[webproxy] nightly update: %v", err)
				} else {
					log.Printf("[webproxy] nightly update: %s", sum)
				}
			}
		}()
	})
}

// WebProxyDownReason reports why the enabled Web Proxy is not serving ("" =
// it is serving, or the feature is off, or a start/stop/restart is running).
// Feeds the server's Live Alerts: the proxy is a system service.
func WebProxyDownReason(configDir string) string {
	c, err := webproxy.Load(configDir)
	if err != nil || !c.Enabled || WebProxyOp() != "" {
		return ""
	}
	info := webProxyInfo()
	switch {
	case !info.Exists || !info.IsOurs:
		return "the proxy container is missing"
	case !info.Running:
		if LoadWebProxyState(configDir).UserStopped {
			return "stopped from the Web Proxy page"
		}
		return "the proxy container is stopped"
	}
	if out, err := webProxyExec(nil, `systemctl is-active nginx`); err != nil || strings.TrimSpace(out) != "active" {
		return "nginx is not running"
	}
	return ""
}
