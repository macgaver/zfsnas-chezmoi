package sdn

import (
	"strings"
	"testing"
)

func fwdSample() *Config {
	c := &Config{
		Interfaces: []Interface{
			{ID: "ifwan", Name: "WAN", Kind: "physical", Device: "eth9", Role: "wan", IPv4Mode: "dhcp"},
			{ID: "iflan", Name: "LAN", Kind: "physical", Device: "eth1", Role: "lan", IPv4Mode: "static", IPv4: "192.168.2.1/24"},
		},
		Rules: []Rule{
			{ID: "rfire001", Enabled: true, Interface: "ifwan", Action: "block", Protocol: "any", Source: Endpoint{Type: "auto", Value: "fw-firehol-level1"}, Destination: Endpoint{Type: "any"}},
			{ID: "rall0001", Enabled: true, Interface: "ifwan", Action: "block", Protocol: "any", Source: Endpoint{Type: "any"}, Destination: Endpoint{Type: "any"}},
			{ID: "rlan0001", Enabled: true, Interface: "iflan", Action: "allow", Protocol: "any", Source: Endpoint{Type: "any"}, Destination: Endpoint{Type: "any"}},
		},
		PortForwards: []PortForward{
			{ID: "pfweb001", Enabled: true, Interfaces: []string{"ifwan"}, Protocol: "tcp", PubPorts: "443", Target: "10.156.105.191", TargetPorts: "443", Description: "proxy"},
		},
	}
	c.Normalize()
	return c
}

func ruleIDs(c *Config) string {
	var ids []string
	for _, r := range c.Rules {
		ids = append(ids, r.ID)
	}
	return strings.Join(ids, ",")
}

func TestSyncForwardRules(t *testing.T) {
	c := fwdSample()
	id := ForwardRuleID("pfweb001", "ifwan")
	// Created below the block list, above the catch-all block.
	if got := ruleIDs(c); got != "rfire001,"+id+",rall0001,rlan0001" {
		t.Fatalf("order %s", got)
	}
	r := c.Rules[1]
	if r.Forward != "pfweb001" || r.Action != "allow" || r.Protocol != "tcp" || r.Destination.Value != "10.156.105.191" || r.DstPorts != "443" || !r.Enabled {
		t.Fatalf("linked rule %+v", r)
	}
	c.Settings.Mode = "router"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	// Stable: same id, kept where the admin moved it, Log kept; the rest
	// follows the forward.
	c.Rules[0], c.Rules[1] = c.Rules[1], c.Rules[0]
	c.Rules[0].Log, c.Rules[0].Source = true, Endpoint{Type: "cidr", Value: "1.2.3.4"}
	c.PortForwards[0].TargetPorts, c.PortForwards[0].Source = "8443", Endpoint{Type: "countries", Value: "CA"}
	c.Normalize()
	if got := ruleIDs(c); got != id+",rfire001,rall0001,rlan0001" {
		t.Fatalf("moved rule lost its place: %s", got)
	}
	if r := c.Rules[0]; !r.Log || r.DstPorts != "8443" || r.Source.Type != "countries" {
		t.Fatalf("not in step with the forward: %+v", r)
	}
	// Disabled forward: disabled rule. A second interface: a second rule.
	c.PortForwards[0].Enabled = false
	c.PortForwards[0].Interfaces = []string{"ifwan", "iflan"}
	c.Normalize()
	if len(c.Rules) != 5 || c.Rules[0].Enabled || !strings.Contains(ruleIDs(c), ForwardRuleID("pfweb001", "iflan")) {
		t.Fatalf("rules %s %+v", ruleIDs(c), c.Rules[0])
	}
	// No rule wanted, then the forward deleted: linked rules go.
	c.PortForwards[0].NoRule = true
	c.Normalize()
	if got := ruleIDs(c); got != "rfire001,rall0001,rlan0001" {
		t.Fatalf("no_rule: %s", got)
	}
	c.PortForwards[0].NoRule = false
	c.Normalize()
	c.PortForwards = nil
	c.Normalize()
	if got := ruleIDs(c); got != "rfire001,rall0001,rlan0001" {
		t.Fatalf("forward deleted: %s", got)
	}
}

// Compiled: the forward's connection goes through the WAN's rules — block
// list, then its linked allow — and default-deny, not the old blanket accept.
func TestCompile_ForwardThroughRules(t *testing.T) {
	c := fwdSample()
	c.Settings.Mode = "router"
	got, err := Compile(c, testEnv)
	if err != nil {
		t.Fatal(err)
	}
	fw := chainBody(got, "forward")
	j := strings.Index(fw, `iifname "eth9" ct status dnat meta l4proto tcp ip daddr 10.156.105.191 th dport 443 jump pffw_ifwan`)
	if j < 0 || j > strings.Index(fw, "ct status dnat accept") {
		t.Fatalf("dispatch must come before the blanket accept:\n%s", fw)
	}
	pf := chainBody(got, "pffw_ifwan")
	if !strings.Contains(pf, "jump any_fw") || !strings.Contains(pf, "jump fw_ifwan") || !strings.HasSuffix(strings.TrimSpace(pf), `drop comment "default-deny:ifwan"`) {
		t.Fatalf("forward chain:\n%s", pf)
	}
	wan := chainBody(got, "fw_ifwan")
	b, a := strings.Index(wan, `"r:rfire001"`), strings.Index(wan, `"r:`+ForwardRuleID("pfweb001", "ifwan")+`"`)
	if b < 0 || a < 0 || b > a {
		t.Fatalf("the block list must come before the linked allow:\n%s", wan)
	}
}
