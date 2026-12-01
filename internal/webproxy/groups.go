package webproxy

import (
	"fmt"
	"net/netip"
	"strings"
)

// GroupEnv gives TestGroup what it cannot know itself.
type GroupEnv struct {
	LAN          []netip.Prefix
	CountryOf    func(netip.Addr) string              // ISO code, "" unknown
	CountryCIDRs func(string) ([]netip.Prefix, error) // optional (unused when CountryOf is set)
	FWGroup      func(string) ([]netip.Prefix, error) // optional
}

// GroupTest explains a decision for the "Test an IP" field.
type GroupTest struct {
	Allowed bool   `json:"allowed"` // let in, directly or after a login
	Action  string `json:"action"`  // allow | auth | form | deny | "" (no entry matched: refused)
	Entry   int    `json:"entry"`   // index of the deciding entry, -1 when none
	Reason  string `json:"reason"`
}

// TestGroup applies the rule nginx applies — entries top to bottom, the
// first match decides, no match is refused — and says which entry decided.
func TestGroup(g AccessGroup, a netip.Addr, env GroupEnv) GroupTest {
	a = a.Unmap()
	for i, e := range g.Entries {
		ok, what := matchAddr(e.Match, a, env)
		if !ok {
			continue
		}
		switch e.Action {
		case ActionAllow:
			return GroupTest{Allowed: true, Action: ActionAllow, Entry: i, Reason: fmt.Sprintf("let in by entry %d: %s", i+1, what)}
		case ActionAuth:
			return GroupTest{Allowed: true, Action: ActionAuth, Entry: i, Reason: fmt.Sprintf("asked to sign in by entry %d: %s", i+1, what)}
		case ActionForm:
			return GroupTest{Allowed: true, Action: ActionForm, Entry: i, Reason: fmt.Sprintf("shown the login screen by entry %d: %s", i+1, what)}
		default:
			return GroupTest{Allowed: false, Action: ActionDeny, Entry: i, Reason: fmt.Sprintf("refused by entry %d: %s", i+1, what)}
		}
	}
	return GroupTest{Allowed: false, Entry: -1, Reason: "no entry of this group matches " + a.String() + ": refused"}
}

func matchAddr(m Match, a netip.Addr, env GroupEnv) (bool, string) {
	label := describeMatch(m)
	switch m.Kind {
	case MatchIP:
		x, err := netip.ParseAddr(m.Value)
		return err == nil && x.Unmap() == a, label
	case MatchSubnet:
		p, err := netip.ParsePrefix(m.Value)
		return err == nil && p.Contains(a), label
	case MatchLAN:
		for _, p := range env.LAN {
			if p.Contains(a) {
				return true, label + " (" + p.String() + ")"
			}
		}
	case MatchCountry:
		if env.CountryOf != nil {
			return strings.EqualFold(env.CountryOf(a), m.Value), label
		}
		if env.CountryCIDRs != nil {
			ps, _ := env.CountryCIDRs(m.Value)
			for _, p := range ps {
				if p.Contains(a) {
					return true, label
				}
			}
		}
	case MatchFWGroup:
		if env.FWGroup != nil {
			ps, _ := env.FWGroup(m.Value)
			for _, p := range ps {
				if p.Contains(a) {
					return true, label
				}
			}
		}
	}
	return false, label
}

func describeMatch(m Match) string {
	var s string
	switch m.Kind {
	case MatchLAN:
		s = "“my home networks”"
	case MatchCountry:
		s = "country " + m.Value
	case MatchFWGroup:
		s = "firewall group " + m.Value
	default:
		s = m.Value
	}
	if m.Label != "" {
		s += " — " + m.Label
	}
	return s
}
