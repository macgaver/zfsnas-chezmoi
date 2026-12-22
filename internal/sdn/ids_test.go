package sdn

import (
	"strings"
	"testing"
)

func idsSample() *Config {
	c := twoWAN()
	c.IDS = IDSSettings{Enabled: true, Sources: []string{"abuse.ch/sslbl-c2"}, AlertSeverity: 2,
		Suppressed: []IDSSuppress{{SID: 2013028}, {SID: 2210054, IP: "10.128.8.8"}}}
	c.Normalize()
	return c
}

func TestIDS_DefaultsWhenNeverSet(t *testing.T) {
	c := twoWAN()
	c.IDS.Enabled = true
	c.Normalize()
	if strings.Join(c.IDS.Categories, ",") != "emerging-exploit,emerging-malware,compromised,drop,botcc" {
		t.Fatalf("default categories %v", c.IDS.Categories)
	}
	// An explicitly emptied list stays empty.
	c.IDS.Categories = []string{}
	c.Normalize()
	if len(c.IDS.Categories) != 0 {
		t.Fatal("an empty choice was replaced by the defaults")
	}
}

func TestIDS_Validation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(c *Config)
		path   string
	}{
		{"unknown iface", func(c *Config) { c.IDS.Interfaces = []string{"nope"} }, "ids.interfaces"},
		{"commercial source", func(c *Config) { c.IDS.Sources = []string{"et/pro"} }, "ids.sources"},
		{"bad category", func(c *Config) { c.IDS.Categories = []string{"../x"} }, "ids.categories"},
		{"bad severity", func(c *Config) { c.IDS.AlertSeverity = 4 }, "ids.alert_severity"},
		{"bad sid", func(c *Config) { c.IDS.Suppressed[0].SID = 0 }, "ids.suppressed[0].sid"},
		{"bad suppress ip", func(c *Config) { c.IDS.Suppressed[1].IP = "x" }, "ids.suppressed[1].ip"},
		{"bad network name", func(c *Config) { c.IDS.Networks = []IDSNetwork{{Name: "../x"}} }, "ids.networks"},
		{"network twice", func(c *Config) { c.IDS.Networks = []IDSNetwork{{Name: "host-nat"}, {Name: "host-nat"}} }, "ids.networks"},
		{"bad network subnet", func(c *Config) { c.IDS.Networks = []IDSNetwork{{Name: "host-nat", Subnet: "x"}} }, "ids.networks"},
		{"no wan to watch", func(c *Config) {
			for i := range c.Interfaces {
				c.Interfaces[i].Role = "lan"
			}
			c.Gateways, c.PortForwards, c.SNATRules = nil, nil, nil
		}, "ids.interfaces"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := idsSample()
			tc.mutate(c)
			c.Normalize()
			if e := onlyErr(t, c); e.Path != tc.path {
				t.Fatalf("path %q (%s), want %q", e.Path, e.Message, tc.path)
			}
		})
	}
	if err := idsSample().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestIDS_InterfacesDefaultToWANs(t *testing.T) {
	devs := idsSample().IDSDevices()
	if strings.Join(devs, ",") != "ppp-ifpppoe1" {
		t.Fatalf("watched devices %v", devs)
	}
	c := idsSample()
	c.IDS.Interfaces = []string{"if000800", "ifpppoe1"}
	if got := strings.Join(c.IDSDevices(), ","); got != "br-enp2s0-v800,ppp-ifpppoe1" {
		t.Fatalf("chosen devices %v", got)
	}
}

func TestIDS_IncusNetworks(t *testing.T) {
	// A network is watched on top of the WAN default, or of the interfaces.
	c := idsSample()
	c.IDS.Networks = []IDSNetwork{{Name: "host-nat", Subnet: "10.156.105.1/24"}}
	if got := strings.Join(c.IDSDevices(), ","); got != "host-nat,ppp-ifpppoe1" {
		t.Fatalf("network + default WANs: %v", got)
	}
	c.IDS.Interfaces = []string{"if000800"}
	if got := strings.Join(c.IDSDevices(), ","); got != "br-enp2s0-v800,host-nat" {
		t.Fatalf("network + chosen interface: %v", got)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	y := RenderSuricataYAML(c, IDSPaths{})
	if !strings.Contains(y, "  - interface: host-nat\n") || !strings.Contains(y, ",10.156.105.0/24") {
		t.Fatalf("host-nat not watched or not in HOME_NET:\n%s", y)
	}
	// Adopted later as a Firewall interface: watched as that interface.
	a := idsSample()
	a.IDS.Networks = []IDSNetwork{{Name: "br-enp2s0-v800", Subnet: "10.128.8.0/24"}}
	a.Normalize()
	if len(a.IDS.Networks) != 0 || strings.Join(a.IDS.Interfaces, ",") != "ifpppoe1,if000800" {
		t.Fatalf("not moved to the interfaces: %+v", a.IDS)
	}
	// With no WAN to default to, a network is enough to validate.
	for i := range c.Interfaces {
		c.Interfaces[i].Role = "lan"
	}
	c.Gateways, c.PortForwards, c.SNATRules, c.IDS.Interfaces = nil, nil, nil, []string{}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestRenderSuricataYAML(t *testing.T) {
	golden(t, "suricata.yaml", RenderSuricataYAML(idsSample(), IDSPaths{
		RulesDir: "/labpool/znas-netstats/suricata/rules", LogDir: "/run/znas-sdn-ids", Socket: "/opt/zfsnas/config/sdn/ids-eve.sock",
		Threshold: "/etc/znas-sdn/threshold.config"}))
}

func TestRenderSuricataYAML_HomeNetFallback(t *testing.T) {
	c := idsSample()
	for i := range c.Interfaces {
		if c.Interfaces[i].Role == "lan" {
			c.Interfaces[i].IPv4Mode, c.Interfaces[i].IPv4 = "dhcp", ""
		}
	}
	got := RenderSuricataYAML(c, IDSPaths{})
	if !strings.Contains(got, `HOME_NET: "[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]"`) {
		t.Fatalf("no RFC1918 fallback:\n%s", got)
	}
}

func TestRenderSuricataYAML_HomeNetFallbackWithNetwork(t *testing.T) {
	c := idsSample()
	for i := range c.Interfaces {
		if c.Interfaces[i].Role == "lan" {
			c.Interfaces[i].IPv4Mode, c.Interfaces[i].IPv4 = "dhcp", ""
		}
	}
	c.IDS.Networks = []IDSNetwork{{Name: "host-nat", Subnet: "10.121.167.1/24"}, {Name: "pub", Subnet: "100.64.1.1/24"}}
	got := RenderSuricataYAML(c, IDSPaths{})
	if !strings.Contains(got, `HOME_NET: "[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.1.0/24]"`) {
		t.Fatalf("fallback narrowed or network missing:\n%s", got)
	}
}

func TestRenderThreshold(t *testing.T) {
	got := RenderThreshold(idsSample())
	want := "# Managed by ZNAS Firewall\n" +
		"# built in: engine diagnostics, never an attack\n" +
		"suppress gen_id 1, sig_id 2210059\n" +
		"suppress gen_id 1, sig_id 2013028\nsuppress gen_id 1, sig_id 2210054, track by_either, ip 10.128.8.8\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

// A user suppression of a built-in signature (everyone) is not written twice;
// one limited to an address adds nothing either (already silenced for all).
func TestRenderThreshold_BuiltinNotDuplicated(t *testing.T) {
	c := idsSample()
	c.IDS.Suppressed = append(c.IDS.Suppressed, IDSSuppress{SID: 2210059}, IDSSuppress{SID: 2210059, IP: "10.0.0.9"})
	got := RenderThreshold(c)
	if n := strings.Count(got, "sig_id 2210059"); n != 1 {
		t.Fatalf("built-in sid written %d times:\n%s", n, got)
	}
}

// Checksums are left to the kernel on every capture interface: offloaded or
// GRO-merged packets otherwise raise "invalid checksum" alerts (VPN, PPPoE).
func TestRenderSuricataYAML_NoChecksumChecks(t *testing.T) {
	y := RenderSuricataYAML(idsSample(), IDSPaths{})
	if n, m := strings.Count(y, "  - interface: "), strings.Count(y, "    checksum-checks: no\n"); n == 0 || n != m {
		t.Fatalf("%d capture interfaces, %d with checksum-checks: no\n%s", n, m, y)
	}
}

func TestRenderDisableConf(t *testing.T) {
	groups := []string{"botcc", "botcc.portgrouped", "emerging-games", "emerging-malware", "tor", "drop"}
	got := RenderDisableConf(idsSample(), groups)
	want := "# Managed by ZNAS Firewall: ET Open groups not chosen\ngroup:botcc.portgrouped\ngroup:emerging-games\ngroup:tor\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestSummarize_IDS(t *testing.T) {
	prev, next := idsSample(), idsSample()
	next.IDS.Suppressed = next.IDS.Suppressed[:1]
	if got := Summarize(prev, next); !strings.Contains(got, "intrusion detection edited") {
		t.Fatalf("summary %q", got)
	}
	next = idsSample()
	next.IDS.Enabled = false
	if got := Summarize(prev, next); !strings.Contains(got, "intrusion detection off") {
		t.Fatalf("summary %q", got)
	}
}
