package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"zfsnas/internal/config"
	"zfsnas/internal/sdn"
	"zfsnas/internal/webproxy"
	"zfsnas/system"
)

// runWebProxySyncOnce implements -webproxy-sync: one WebProxySync, printing
// progress and warnings. Exit 0 on success.
func runWebProxySyncOnce(configDir string) int {
	abs, err := filepath.Abs(configDir)
	if err != nil {
		log.Printf("[webproxy] config path: %v", err)
		return 1
	}
	if err := config.Init(abs); err != nil {
		log.Printf("[webproxy] config init: %v", err)
		return 1
	}
	if appCfg, err := config.LoadAppConfig(); err == nil && appCfg.Port > 0 {
		system.WebProxyPortalPort = appCfg.Port
	}
	// The saved location provider (DB-IP or MaxMind) is read from the config
	// dir: without it this command reads DB-IP where the portal reads
	// MaxMind, and renders other country lists than the portal.
	system.SDNSetConfigDir(abs)
	// Open the location databases the way the portal does, or the country
	// lists would be rendered empty and refuse every visitor of a
	// country-limited address. The proxy's own directory first (WebProxySync
	// sets it again: no change then), then the Firewall's, which wins.
	c, err := webproxy.Load(abs)
	if err != nil {
		fmt.Println("error:", err)
		return 1
	}
	if c.Enabled {
		system.SetWebProxyStatsDir(c.Settings.StatsDir)
	}
	if fw, err := (sdn.Store{Dir: abs}).LoadConfirmed(); err == nil && fw.Settings.StatsDir != "" {
		system.SDNSetGeoDir(system.SDNGeoDir(fw.Settings.StatsDir))
	}
	if system.SDNGeo() == nil && webProxyUsesCountries(c) {
		fmt.Println("error: the location database could not be opened, and an access group uses a country: not applying (the country would match nobody). Let the portal apply instead.")
		return 1
	}
	warnings, err := system.WebProxySync(context.Background(), abs, func(s string) { fmt.Println(s) })
	for _, w := range warnings {
		fmt.Println("warning:", w)
	}
	if err != nil {
		fmt.Println("error:", err)
		return 1
	}
	st := system.LoadWebProxyState(abs)
	fmt.Printf("live generation: %s\n", st.Gen)
	return 0
}

func webProxyUsesCountries(c *webproxy.Config) bool {
	for _, g := range c.Groups {
		for _, e := range g.Entries {
			if e.Match.Kind == webproxy.MatchCountry {
				return true
			}
		}
	}
	return false
}

// runWebProxyCredOnce implements -webproxy-cred: JSON credentials on stdin.
func runWebProxyCredOnce(configDir, ref string) int {
	abs, _ := filepath.Abs(configDir)
	var m map[string]string
	if err := json.NewDecoder(os.Stdin).Decode(&m); err != nil {
		fmt.Println("error: expected a JSON object on stdin:", err)
		return 1
	}
	if err := system.WebProxySaveCred(abs, ref, m); err != nil {
		fmt.Println("error:", err)
		return 1
	}
	fmt.Println("saved credentials", ref)
	return 0
}

// runWebProxyIssueOnce implements -webproxy-issue.
func runWebProxyIssueOnce(configDir string) int {
	abs, _ := filepath.Abs(configDir)
	if err := config.Init(abs); err != nil {
		fmt.Println("error:", err)
		return 1
	}
	c, err := webproxy.Load(abs)
	if err != nil {
		fmt.Println("error:", err)
		return 1
	}
	rc := 0
	for _, n := range system.WebProxyCertNeeds(c) {
		fmt.Printf("== %s %v\n", n.Name, n.Names)
		if err := system.WebProxyIssue(context.Background(), abs, n, func(s string) { fmt.Println("  " + s) }); err != nil {
			fmt.Println("  error:", err)
			rc = 1
		}
	}
	return rc
}
