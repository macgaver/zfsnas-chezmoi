package sdn

// Linked firewall rules of the port forwards. A forwarded connection goes
// through the rules of its inbound interface like any other (Compile:
// forwardDispatch), so each forward has an allow rule per inbound interface
// letting its source reach its target — unless the admin chose to write
// that rule (NoRule). Rules above it (a block list, countries) win.

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strings"
)

// ForwardRuleID is the linked rule's id: the same forward and interface
// always give the same id (counters and history survive a reload).
func ForwardRuleID(forwardID, ifaceID string) string {
	h := sha256.Sum256([]byte("pf\x00" + forwardID + "\x00" + ifaceID))
	return "f" + hex.EncodeToString(h[:])[:15]
}

// ForwardRuleDescription is the linked rule's description.
func ForwardRuleDescription(f PortForward) string {
	d := strings.TrimSpace(f.Description)
	if d == "" {
		d = f.Protocol + " " + f.PubPorts + " → " + f.Target
	}
	return d
}

// SyncForwardRules keeps the linked rules in step with the forwards: one
// allow rule per inbound interface of each forward with a target, same
// protocol and source, to the target address and ports. A forward's new
// rule goes just above the first catch-all block of that interface (block
// or reject from any to any), else last — so rules naming a source stay
// above it. Rules of a forward gone, without a rule (NoRule) or no longer
// arriving on that interface are removed.
func (c *Config) SyncForwardRules() {
	fwd := map[string]*PortForward{}
	for i := range c.PortForwards {
		fwd[c.PortForwards[i].ID] = &c.PortForwards[i]
	}
	want := func(f *PortForward, iface string) bool {
		if f == nil || f.NoRule || !containsString(f.Interfaces, iface) {
			return false
		}
		_, err := netip.ParseAddr(f.Target)
		return err == nil
	}
	have := map[string]bool{}
	rules := c.Rules[:0]
	for _, r := range c.Rules {
		if r.Forward == "" {
			rules = append(rules, r)
			continue
		}
		f := fwd[r.Forward]
		if !want(f, r.Interface) || have[r.Forward+"\x00"+r.Interface] {
			continue
		}
		have[r.Forward+"\x00"+r.Interface] = true
		linkForwardRule(&r, *f)
		rules = append(rules, r)
	}
	c.Rules = rules
	for i := range c.PortForwards {
		f := &c.PortForwards[i]
		for _, iface := range f.Interfaces {
			if !want(f, iface) || have[f.ID+"\x00"+iface] {
				continue
			}
			have[f.ID+"\x00"+iface] = true
			r := Rule{ID: ForwardRuleID(f.ID, iface), Interface: iface, Forward: f.ID}
			linkForwardRule(&r, *f)
			at := len(c.Rules)
			for k, x := range c.Rules {
				if x.Interface == iface && x.Enabled && (x.Action == "block" || x.Action == "reject") && x.Forward == "" &&
					(x.Source.Type == "" || x.Source.Type == "any") && (x.Destination.Type == "" || x.Destination.Type == "any") && x.DstPorts == "" {
					at = k
					break
				}
			}
			c.Rules = append(c.Rules[:at], append([]Rule{r}, c.Rules[at:]...)...)
		}
	}
}

// linkForwardRule sets what a linked rule takes from its forward.
func linkForwardRule(r *Rule, f PortForward) {
	r.Enabled = f.Enabled
	r.Action = "allow"
	r.Protocol = f.Protocol
	r.Source = f.Source
	if r.Source.Type == "" {
		r.Source = Endpoint{Type: "any"}
	}
	r.Destination = Endpoint{Type: "cidr", Value: f.Target}
	r.DstPorts = f.TargetPorts
	r.Description = ForwardRuleDescription(f)
	r.Gateway, r.OnlyGateway = "", false
}
