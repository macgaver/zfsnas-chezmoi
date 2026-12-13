package alerts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// AnyTargetWants must consult the full matchesEvent table. A previous copy of
// this logic in handlers only knew smart_error/wearout_exceeded, which silently
// disabled the scrub-errors and security-updates polling gates.
func TestAnyTargetWantsCoversAllKeys(t *testing.T) {
	keys := []EventKey{
		EventPoolDegraded, EventPoolDataErrors, EventSmartError, EventWearoutExceeded,
		EventPoolUsage, EventDatasetQuota,
		EventFailedLogin, EventSecurityUpdates, EventScrubErrors,
		EventSnapshotFailure, EventReplicationFailure, EventUserCreated,
		EventShareCreated, EventPoolActions, EventVMStartFailure,
		EventVMUnexpectedStop, EventVMCreatedDeleted, EventVMSnapshotFailure,
		EventVMBackupFailure, EventVMDiskFull, EventVMHostSaturation,
		EventComposeUpdateFailure, EventInterlinkUnreachable,
		EventUPSPowerChanged,
		EventFwGatewayDown, EventFwGatewayUp, EventFwFailover, EventFwPPPoEReconnect,
		EventFwAutoRevert, EventFwSafeMode, EventIDSHigh, EventIDSMedium, EventIDSLow,
		EventWPCertFailed, EventWPCertExpiring, EventWPAutoBan, EventWPNewCountry,
		EventWPTargetDown, EventWPTargetUp, EventWP2FAFailed,
	}
	all := EventConfig{
		PoolDegraded: true, PoolDataErrors: true, SmartError: true, WearoutExceeded: true,
		PoolUsage: true, DatasetQuota: true,
		FailedLoginAlert: true, SecurityUpdates: true, ScrubErrors: true,
		SnapshotFailure: true, ReplicationFailure: true, UserCreatedDeleted: true,
		ShareCreatedDeleted: true, PoolActions: true, VMStartFailure: true,
		VMUnexpectedStop: true, VMCreatedDeleted: true, VMSnapshotFailure: true,
		VMBackupFailure: true, VMDiskFull: true, VMHostSaturation: true,
		ComposeUpdateFailure: true, InterlinkUnreachable: true,
		UPSPowerChanged: true,
		FwGatewayDown:   true, FwGatewayUp: true, FwFailover: true, FwPPPoEReconnect: true,
		FwAutoRevert: true, FwSafeMode: true, IDSHigh: true, IDSMedium: true, IDSLow: true,
		WPCertFailed: true, WPCertExpiring: true, WPAutoBan: true, WPNewCountry: true,
		WPTargetDown: true, WPTargetUp: true, WP2FAFailed: true,
	}
	cfg := &AlertConfig{WebSocket: WebSocketTarget{Enabled: true, Events: all}}
	for _, k := range keys {
		if !AnyTargetWants(cfg, k) {
			t.Errorf("AnyTargetWants(%q) = false with every event enabled — matchesEvent is missing a case", k)
		}
	}

	none := &AlertConfig{WebSocket: WebSocketTarget{Enabled: true}}
	for _, k := range keys {
		if AnyTargetWants(none, k) {
			t.Errorf("AnyTargetWants(%q) = true with every event disabled", k)
		}
	}

	// A disabled target must not count, even with the event subscribed.
	disabled := &AlertConfig{WebSocket: WebSocketTarget{Enabled: false, Events: all}}
	if AnyTargetWants(disabled, EventInterlinkUnreachable) {
		t.Error("AnyTargetWants counted a disabled target")
	}
}

// SendSync is what the UPS pre-shutdown notice uses: unlike Send it must not
// return until delivery is settled, and it must never outlast its timeout.
func TestSendSyncWithNoSubscribersIsInstantAndNotAnError(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ZFSNAS_CONFIG_DIR", dir)
	start := time.Now()
	attempted, delivered, err := SendSync(EventUPSPowerChanged, "s", "e", "d", 5*time.Second)
	if err != nil {
		t.Fatalf("no configured targets should not be an error: %v", err)
	}
	if attempted != 0 || delivered != 0 {
		t.Errorf("attempted=%d delivered=%d, want 0/0", attempted, delivered)
	}
	if el := time.Since(start); el > time.Second {
		t.Errorf("took %s with nothing configured", el)
	}
}

// A file written before the per-event network keys keeps what it subscribed:
// each old grouped flag becomes all of its events, the IDS flag follows the
// old severity level, and the conversion is saved once.
func TestLoadConvertsGroupedNetworkEvents(t *testing.T) {
	dir := t.TempDir()
	old := configDir
	configDir = dir
	defer func() { configDir = old }()
	oldLevel := legacyIDSLevel
	legacyIDSLevel = func() int { return 2 }
	defer func() { legacyIDSLevel = oldLevel }()

	file := `{"email":{"enabled":true,"events":{"pool_degraded":true,"firewall_events":true,"ids_alerts":true,"webproxy_cert":false,"webproxy_access":true}},
	  "ntfy":{"enabled":true,"events":{"firewall_events":false,"ids_alerts":false,"webproxy_cert":true,"webproxy_access":false}}}`
	if err := os.WriteFile(filepath.Join(dir, "alerts.json"), []byte(file), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	em, nt := cfg.Email.Events, cfg.Ntfy.Events
	if !em.PoolDegraded || !em.FwGatewayDown || !em.FwSafeMode || !em.FwAutoRevert {
		t.Errorf("email firewall events not carried over: %+v", em)
	}
	if !em.IDSHigh || !em.IDSMedium || em.IDSLow {
		t.Errorf("email IDS want high+medium (old level 2): %+v", em)
	}
	if em.WPCertFailed || em.WPCertExpiring || !em.WPNewCountry || !em.WPAutoBan || !em.WP2FAFailed || !em.WPTargetDown {
		t.Errorf("email web proxy events wrong: %+v", em)
	}
	if nt.FwGatewayDown || nt.IDSHigh || !nt.WPCertFailed || !nt.WPCertExpiring || nt.WPNewCountry {
		t.Errorf("ntfy events wrong: %+v", nt)
	}
	// A target absent from the file had the old defaults (every group on),
	// so IDS follows the old level too.
	if gt := cfg.Gotify.Events; !gt.FwGatewayDown || !gt.IDSHigh || !gt.IDSMedium || gt.IDSLow || !gt.WPNewCountry || !gt.WPCertFailed {
		t.Errorf("absent target lost its defaults: %+v", gt)
	}

	// Saved converted: a later change of the old level changes nothing, and
	// an event turned off after the conversion stays off.
	legacyIDSLevel = func() int { return 3 }
	cfg.Email.Events.WPNewCountry = false
	if err := Save(cfg); err != nil {
		t.Fatal(err)
	}
	again, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if again.Email.Events.IDSLow || again.Email.Events.WPNewCountry || again.Email.Events.NetEventsV != 1 {
		t.Errorf("conversion ran twice: %+v", again.Email.Events)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "alerts.json"))
	if strings.Contains(string(raw), "webproxy_access") || strings.Contains(string(raw), "firewall_events") {
		t.Error("old grouped keys still written")
	}
}

// A new install starts with the network events on, except medium and low IDS.
func TestNewInstallNetworkDefaults(t *testing.T) {
	old := configDir
	configDir = t.TempDir()
	defer func() { configDir = old }()
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	ev := cfg.Email.Events
	if !ev.FwGatewayDown || !ev.IDSHigh || ev.IDSMedium || ev.IDSLow || !ev.WPNewCountry || ev.NetEventsV != 1 {
		t.Errorf("defaults: %+v", ev)
	}
}
