package ids

// Parsing of Suricata rules, for the signature explanation popup (IDS
// alerts → click a SID). Only what a reader needs: header, message, class,
// references, metadata, flow/threshold and the content matches with the
// buffer each one inspects.

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Rule is one parsed signature.
type Rule struct {
	SID       int                 `json:"sid"`
	Rev       int                 `json:"rev"`
	Enabled   bool                `json:"enabled"` // false: commented out in the rule file
	Action    string              `json:"action"`
	Proto     string              `json:"proto"`
	Src       string              `json:"src"`
	SrcPorts  string              `json:"src_ports"`
	Direction string              `json:"direction"` // -> | <>
	Dst       string              `json:"dst"`
	DstPorts  string              `json:"dst_ports"`
	Msg       string              `json:"msg"`
	Classtype string              `json:"classtype,omitempty"`
	ClassDesc string              `json:"class_desc,omitempty"`
	ClassPrio int                 `json:"class_prio,omitempty"`
	Refs      []RuleRef           `json:"refs,omitempty"`
	Meta      map[string][]string `json:"meta,omitempty"`
	Flow      []string            `json:"flow,omitempty"`
	Flowbits  []string            `json:"flowbits,omitempty"`
	Threshold string              `json:"threshold,omitempty"` // threshold / detection_filter value
	Flags     string              `json:"flags,omitempty"`     // TCP flags
	Dsize     string              `json:"dsize,omitempty"`
	Itype     string              `json:"itype,omitempty"`
	Matches   []RuleMatch         `json:"matches,omitempty"`
	File      string              `json:"file"`
	Raw       string              `json:"raw"`
}

// RuleRef is one reference; URL is empty when the type has no known site.
type RuleRef struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	URL   string `json:"url,omitempty"`
}

// RuleMatch is one content/pcre/dataset test and the buffer it inspects.
type RuleMatch struct {
	Kind    string `json:"kind"`             // content | pcre | dataset | iprep | byte_test …
	Buffer  string `json:"buffer,omitempty"` // http.uri, dns.query, … ("" = packet payload)
	Value   string `json:"value"`            // printable form (hex bytes kept as |xx|)
	Nocase  bool   `json:"nocase,omitempty"`
	Negated bool   `json:"negated,omitempty"`
}

// splitOptions splits "a:1; b:"x\;y"; c;" on unescaped ';' outside quotes.
func splitOptions(s string) []string {
	var out []string
	var cur strings.Builder
	inQ := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '\\' && i+1 < len(s):
			cur.WriteByte(ch)
			cur.WriteByte(s[i+1])
			i++
			continue
		case ch == '"':
			inQ = !inQ
		case ch == ';' && !inQ:
			if t := strings.TrimSpace(cur.String()); t != "" {
				out = append(out, t)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if t := strings.TrimSpace(cur.String()); t != "" {
		out = append(out, t)
	}
	return out
}

func unquote(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
	}
	r := strings.NewReplacer(`\"`, `"`, `\;`, `;`, `\\`, `\`, `\:`, `:`)
	return r.Replace(v)
}

// printable turns a content value into text: |41 42| hex runs become
// their characters when printable, else stay as |xx xx|.
func printable(v string) string {
	var b strings.Builder
	for {
		i := strings.IndexByte(v, '|')
		if i < 0 {
			b.WriteString(v)
			return b.String()
		}
		j := strings.IndexByte(v[i+1:], '|')
		if j < 0 {
			b.WriteString(v)
			return b.String()
		}
		b.WriteString(v[:i])
		hex := strings.Fields(v[i+1 : i+1+j])
		var raw []byte
		ok := true
		for _, h := range hex {
			n, err := strconv.ParseUint(h, 16, 8)
			if err != nil {
				ok = false
				break
			}
			raw = append(raw, byte(n))
		}
		allPrint := ok && len(raw) > 0
		for _, c := range raw {
			if c < 0x20 || c > 0x7e {
				allPrint = false
			}
		}
		if allPrint {
			b.Write(raw)
		} else {
			b.WriteString("|" + strings.Join(hex, " ") + "|")
		}
		v = v[i+1+j+1:]
	}
}

// legacy content modifiers that name the buffer of the content before them
var legacyBuffers = map[string]string{
	"http_uri": "http.uri", "http_raw_uri": "http.uri.raw", "http_header": "http.header", "http_raw_header": "http.header.raw",
	"http_method": "http.method", "http_cookie": "http.cookie", "http_user_agent": "http.user_agent", "http_host": "http.host",
	"http_raw_host": "http.host.raw", "http_client_body": "http.request_body", "http_server_body": "http.response_body",
	"http_stat_code": "http.stat_code", "http_stat_msg": "http.stat_msg",
}

// sticky buffers written without a dot (older names)
var plainSticky = map[string]string{
	"file_data": "file.data", "pkt_data": "", "dns_query": "dns.query", "tls_sni": "tls.sni", "tls_cert_subject": "tls.cert_subject",
	"tls_cert_issuer": "tls.cert_issuer", "ja3_hash": "ja3.hash", "ja3s_hash": "ja3s.hash", "base64_data": "base64.data",
}

var ruleHead = regexp.MustCompile(`^\s*(#\s*)?(alert|drop|reject|pass|rejectsrc|rejectdst|rejectboth)\s+(\S+)\s+(\S+)\s+(\S+)\s+(->|<>)\s+(\S+)\s+(\S+)\s*\((.*)\)\s*$`)

// ParseRule parses one rule line ("# alert …" = disabled). ok is false for
// anything that is not a rule.
func ParseRule(line string) (Rule, bool) {
	m := ruleHead.FindStringSubmatch(line)
	if m == nil {
		return Rule{}, false
	}
	r := Rule{Enabled: m[1] == "", Action: m[2], Proto: m[3], Src: m[4], SrcPorts: m[5], Direction: m[6], Dst: m[7], DstPorts: m[8],
		Raw: strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "#"))}
	r.Raw = strings.TrimSpace(r.Raw)
	buffer := ""
	for _, opt := range splitOptions(m[9]) {
		key, val, hasVal := strings.Cut(opt, ":")
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if !hasVal {
			if b, ok := legacyBuffers[key]; ok && len(r.Matches) > 0 {
				r.Matches[len(r.Matches)-1].Buffer = b
				continue
			}
			if key == "nocase" && len(r.Matches) > 0 {
				r.Matches[len(r.Matches)-1].Nocase = true
				continue
			}
			if b, ok := plainSticky[key]; ok {
				buffer = b
				continue
			}
			if strings.Contains(key, ".") {
				buffer = key
			}
			continue
		}
		switch key {
		case "msg":
			r.Msg = unquote(val)
		case "sid":
			r.SID, _ = strconv.Atoi(val)
		case "rev":
			r.Rev, _ = strconv.Atoi(val)
		case "classtype":
			r.Classtype = val
		case "reference":
			t, v, _ := strings.Cut(val, ",")
			ref := RuleRef{Type: strings.ToLower(strings.TrimSpace(t)), Value: strings.TrimSpace(v)}
			ref.URL = refURL(ref.Type, ref.Value)
			r.Refs = append(r.Refs, ref)
		case "metadata":
			if r.Meta == nil {
				r.Meta = map[string][]string{}
			}
			for _, kv := range strings.Split(val, ",") {
				k, v, _ := strings.Cut(strings.TrimSpace(kv), " ")
				if k = strings.TrimSpace(k); k != "" {
					r.Meta[k] = append(r.Meta[k], strings.TrimSpace(v))
				}
			}
		case "flow":
			for _, f := range strings.Split(val, ",") {
				r.Flow = append(r.Flow, strings.TrimSpace(f))
			}
		case "flowbits":
			r.Flowbits = append(r.Flowbits, val)
		case "threshold", "detection_filter":
			r.Threshold = val
		case "flags":
			r.Flags = val
		case "dsize":
			r.Dsize = val
		case "itype":
			r.Itype = val
		case "content", "pcre":
			neg := strings.HasPrefix(val, "!")
			v := unquote(strings.TrimPrefix(val, "!"))
			if key == "content" {
				v = printable(v)
			}
			r.Matches = append(r.Matches, RuleMatch{Kind: key, Buffer: buffer, Value: v, Negated: neg})
		case "dataset", "iprep", "byte_test", "byte_jump", "isdataat", "urilen", "ja3.hash", "tls.fingerprint":
			r.Matches = append(r.Matches, RuleMatch{Kind: key, Buffer: buffer, Value: val})
		}
	}
	if r.SID == 0 {
		return Rule{}, false
	}
	return r, true
}

// refURL: where a reference can be read (types from Suricata's
// reference.config whose sites still exist).
func refURL(t, v string) string {
	if v == "" || strings.ContainsAny(v, " \"'<>") {
		return ""
	}
	switch t {
	case "url":
		v = strings.TrimPrefix(strings.TrimPrefix(v, "http://"), "https://")
		return "https://" + v
	case "cve":
		v = strings.TrimPrefix(strings.ToUpper(v), "CVE-")
		return "https://nvd.nist.gov/vuln/detail/CVE-" + v
	case "md5", "sha256":
		return "https://www.virustotal.com/gui/file/" + v
	case "nessus":
		return "https://www.tenable.com/plugins/nessus/" + v
	case "msb":
		return "https://learn.microsoft.com/en-us/security-updates/securitybulletins/" + strings.ToLower(v)
	}
	return ""
}

// Classification is one classtype (Suricata classification.config).
type Classification struct {
	Desc string
	Prio int
}

// defaultClasses: Suricata's and Emerging Threats' classification.config,
// used when the host has none.
var defaultClasses = map[string]Classification{
	"not-suspicious": {"Not Suspicious Traffic", 3}, "unknown": {"Unknown Traffic", 3}, "bad-unknown": {"Potentially Bad Traffic", 2},
	"attempted-recon": {"Attempted Information Leak", 2}, "successful-recon-limited": {"Information Leak", 2},
	"successful-recon-largescale": {"Large Scale Information Leak", 2}, "attempted-dos": {"Attempted Denial of Service", 2},
	"successful-dos": {"Denial of Service", 2}, "attempted-user": {"Attempted User Privilege Gain", 1},
	"unsuccessful-user": {"Unsuccessful User Privilege Gain", 1}, "successful-user": {"Successful User Privilege Gain", 1},
	"attempted-admin": {"Attempted Administrator Privilege Gain", 1}, "successful-admin": {"Successful Administrator Privilege Gain", 1},
	"rpc-portmap-decode": {"Decode of an RPC Query", 2}, "shellcode-detect": {"Executable code was detected", 1},
	"string-detect": {"A suspicious string was detected", 3}, "suspicious-filename-detect": {"A suspicious filename was detected", 2},
	"suspicious-login": {"An attempted login using a suspicious username was detected", 2}, "system-call-detect": {"A system call was detected", 2},
	"tcp-connection": {"A TCP connection was detected", 4}, "trojan-activity": {"A Network Trojan was detected", 1},
	"unusual-client-port-connection": {"A client was using an unusual port", 2}, "network-scan": {"Detection of a Network Scan", 3},
	"denial-of-service": {"Detection of a Denial of Service Attack", 2}, "non-standard-protocol": {"Detection of a non-standard protocol or event", 2},
	"protocol-command-decode": {"Generic Protocol Command Decode", 3}, "web-application-activity": {"Access to a potentially vulnerable web application", 2},
	"web-application-attack": {"Web Application Attack", 1}, "misc-activity": {"Misc activity", 3}, "misc-attack": {"Misc Attack", 2},
	"icmp-event": {"Generic ICMP event", 3}, "inappropriate-content": {"Inappropriate Content was Detected", 1},
	"policy-violation": {"Potential Corporate Privacy Violation", 1}, "default-login-attempt": {"Attempt to login by a default username and password", 2},
	"targeted-activity": {"Targeted Malicious Activity was Detected", 1}, "exploit-kit": {"Exploit Kit Activity Detected", 1},
	"external-ip-check": {"Device Retrieving External IP Address Detected", 2}, "domain-c2": {"Domain Observed Used for C2 Detected", 1},
	"pup-activity": {"Possibly Unwanted Program Detected", 2}, "credential-theft": {"Successful Credential Theft Detected", 1},
	"social-engineering": {"Possible Social Engineering Attempted", 2}, "coin-mining": {"Crypto Currency Mining Activity Detected", 2},
	"command-and-control": {"Malware Command and Control Activity Detected", 1},
}

// LoadClassifications reads classification.config files, over the defaults.
func LoadClassifications(paths ...string) map[string]Classification {
	out := map[string]Classification{}
	for k, v := range defaultClasses {
		out[k] = v
	}
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			l := strings.TrimSpace(sc.Text())
			rest, ok := strings.CutPrefix(l, "config classification:")
			if !ok {
				continue
			}
			parts := strings.Split(rest, ",")
			if len(parts) < 3 {
				continue
			}
			prio, _ := strconv.Atoi(strings.TrimSpace(parts[len(parts)-1]))
			out[strings.TrimSpace(parts[0])] = Classification{strings.TrimSpace(strings.Join(parts[1:len(parts)-1], ",")), prio}
		}
		f.Close()
	}
	return out
}

// FindRule looks for a SID in rule files (first enabled match wins, else
// the first disabled one). Directories are searched for *.rules.
func FindRule(sid int, paths ...string) (Rule, bool) {
	needle := []byte("sid:" + strconv.Itoa(sid) + ";")
	var disabled *Rule
	for _, p := range expandRulePaths(paths) {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		r, ok := findIn(f, needle, sid)
		f.Close()
		if !ok {
			continue
		}
		r.File = filepath.Base(p)
		if r.Enabled {
			return r, true
		}
		if disabled == nil {
			disabled = &r
		}
	}
	if disabled != nil {
		return *disabled, true
	}
	return Rule{}, false
}

func expandRulePaths(paths []string) []string {
	var out []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		if !st.IsDir() {
			out = append(out, p)
			continue
		}
		m, _ := filepath.Glob(filepath.Join(p, "*.rules"))
		sort.Strings(m)
		out = append(out, m...)
	}
	return out
}

func findIn(rd io.Reader, needle []byte, sid int) (Rule, bool) {
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	var disabled *Rule
	for sc.Scan() {
		l := sc.Bytes()
		if !bytes.Contains(l, needle) {
			continue
		}
		// "sid:123;" also matches inside "sid:1123;": check the parse.
		r, ok := ParseRule(string(l))
		if !ok || r.SID != sid {
			continue
		}
		if r.Enabled {
			return r, true
		}
		if disabled == nil {
			disabled = &r
		}
	}
	if disabled != nil {
		return *disabled, true
	}
	return Rule{}, false
}
