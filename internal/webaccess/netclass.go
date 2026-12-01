package webaccess

import "strings"

// Network kinds shown next to a visitor's provider in the access report.
const (
	NetISP     = "isp"     // an ordinary internet provider (home or business line)
	NetMobile  = "mobile"  // a mobile carrier: phones on 4G/5G
	NetHosting = "hosting" // a data center / cloud: servers, scanners, most VPN exits
	NetTor     = "tor"     // a Tor exit node: the real sender is hidden
	NetUnknown = ""        // no ASN known (no database yet, private address…)
)

// NetLabel is the human wording of a network kind.
func NetLabel(kind string) string {
	switch kind {
	case NetISP:
		return "Internet provider"
	case NetMobile:
		return "Mobile network"
	case NetHosting:
		return "Data center / cloud"
	case NetTor:
		return "Tor (anonymous)"
	}
	return "Unknown network"
}

// hostingASNs are large cloud and hosting networks. The organisation-name
// keywords below catch the long tail; this table catches the big ones whose
// names say nothing about hosting ("Amazon.com, Inc.", "Google LLC").
var hostingASNs = map[uint]bool{
	16509:  true, // Amazon (AWS)
	14618:  true, // Amazon (AWS)
	15169:  true, // Google
	396982: true, // Google Cloud
	8075:   true, // Microsoft (Azure)
	14061:  true, // DigitalOcean
	16276:  true, // OVH
	24940:  true, // Hetzner
	63949:  true, // Akamai Connected Cloud (Linode)
	20473:  true, // Vultr (Choopa)
	51167:  true, // Contabo
	31898:  true, // Oracle Cloud
	45102:  true, // Alibaba Cloud
	132203: true, // Tencent Cloud
	12876:  true, // Scaleway
	13335:  true, // Cloudflare
	60781:  true, // Leaseweb
	16265:  true, // Leaseweb
	9009:   true, // M247 (many commercial VPN exits)
	8560:   true, // IONOS
	36352:  true, // ColoCrossing
	46606:  true, // Unified Layer
	26496:  true, // GoDaddy
	197540: true, // netcup
	49981:  true, // WorldStream
}

// mobileASNs are carriers whose names don't say "mobile"/"wireless".
var mobileASNs = map[uint]bool{
	21928: true, // T-Mobile USA
	22394: true, // Verizon Wireless (Cellco Partnership)
	20057: true, // AT&T Mobility
}

// Phrases match anywhere in the organisation name; tokens only as whole
// words ("lte" must not match "Delta", "colo" not "Colombia").
var (
	hostingPhrases = []string{"hosting", "cloud", "data center", "datacenter", "data-center", "colocation", "dedicated", "virtual private"}
	hostingTokens  = []string{"vps", "colo", "server", "servers"}
	mobilePhrases  = []string{"mobile", "mobility", "wireless", "cellular"}
	mobileTokens   = []string{"lte", "5g", "4g"}
)

// ClassifyNetwork names the kind of network an address belongs to, from its
// ASN and organisation (GeoIP ASN database) and whether it is a listed Tor
// exit. Best effort: a provider that runs both a home and a mobile network
// under one ASN reads as an internet provider.
func ClassifyNetwork(asn uint, org string, torExit bool) string {
	if torExit {
		return NetTor
	}
	if asn == 0 && org == "" {
		return NetUnknown
	}
	if hostingASNs[asn] {
		return NetHosting
	}
	if mobileASNs[asn] {
		return NetMobile
	}
	o := strings.ToLower(org)
	words := map[string]bool{}
	for _, w := range strings.FieldsFunc(o, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	}) {
		words[w] = true
	}
	if orgMatches(o, words, hostingPhrases, hostingTokens) {
		return NetHosting
	}
	if orgMatches(o, words, mobilePhrases, mobileTokens) {
		return NetMobile
	}
	return NetISP
}

func orgMatches(org string, words map[string]bool, phrases, tokens []string) bool {
	for _, p := range phrases {
		if strings.Contains(org, p) {
			return true
		}
	}
	for _, t := range tokens {
		if words[t] {
			return true
		}
	}
	return false
}
