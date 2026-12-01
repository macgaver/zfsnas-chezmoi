package webproxy

// Custom request headers sent to the app (web address → Advanced →
// Headers). A value is text with optional variables ($host, $remote_addr…,
// from a fixed list) and is always written quoted, so it can never add an
// nginx directive. $znas_user is the proxy user who signed in (Basic Auth
// or Login Screen), empty for visitors let in without signing in.

import (
	"fmt"
	"regexp"
	"strings"
)

// Header is one header sent to the app. Secret: the value is never shown
// again (API: empty Value with ValueSet).
type Header struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Secret   bool   `json:"secret,omitempty"`
	ValueSet bool   `json:"value_set,omitempty"` // API only: a secret value is stored
}

// MaxHeaders per web address.
const MaxHeaders = 32

var reHeaderName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// HeaderVars are the variables a header value may use.
var HeaderVars = []string{"host", "http_host", "remote_addr", "remote_port", "proxy_add_x_forwarded_for",
	"scheme", "request_uri", "uri", "server_port", "server_name", "ssl_server_name", "znas_user"}

// headerForbidden: hop-by-hop or framing headers nginx manages itself, and
// the proxy's own.
func headerForbidden(name string) bool {
	n := strings.ToLower(name)
	switch n {
	case "connection", "upgrade", "content-length", "transfer-encoding", "te", "keep-alive", "proxy-connection", "trailer":
		return true
	}
	return strings.HasPrefix(n, "x-wpauth-")
}

var reVar = regexp.MustCompile(`\$(\{[A-Za-z0-9_]+\}|[A-Za-z0-9_]+)`)

func headerVarOK(v string) bool {
	if strings.HasPrefix(v, "http_") && len(v) > 5 {
		return true // a request header passed on ($http_x_something)
	}
	for _, x := range HeaderVars {
		if v == x {
			return true
		}
	}
	return false
}

// validateHeaders checks one address's headers.
func validateHeaders(p string, hs []Header, add func(path, format string, a ...any)) {
	if len(hs) > MaxHeaders {
		add(p, "at most %d headers", MaxHeaders)
	}
	seen := map[string]bool{}
	for i, h := range hs {
		hp := fmt.Sprintf("%s[%d]", p, i)
		switch {
		case !reHeaderName.MatchString(h.Name):
			add(hp+".name", "%q is not a valid header name (letters, digits, - and _)", h.Name)
		case headerForbidden(h.Name):
			add(hp+".name", "%s is managed by the proxy and cannot be set", h.Name)
		case seen[strings.ToLower(h.Name)]:
			add(hp+".name", "%s is listed twice", h.Name)
		}
		seen[strings.ToLower(h.Name)] = true
		if len(h.Value) > 2048 {
			add(hp+".value", "value too long (2048 characters at most)")
		}
		for _, r := range h.Value {
			if r < 0x20 || r == 0x7f {
				add(hp+".value", "the value cannot contain line breaks or control characters")
				break
			}
		}
		if err := checkHeaderVars(h.Value); err != nil {
			add(hp+".value", "%v", err)
		}
	}
}

func checkHeaderVars(v string) error {
	rest := reVar.ReplaceAllStringFunc(v, func(m string) string {
		name := strings.Trim(m[1:], "{}")
		if headerVarOK(name) {
			return ""
		}
		return m
	})
	if i := strings.IndexByte(rest, '$'); i >= 0 {
		bad := reVar.FindString(rest[i:])
		if bad == "" {
			return fmt.Errorf("a lone $ is not allowed (nginx reads it as a variable)")
		}
		return fmt.Errorf("unknown variable %s: use one of $%s, or $http_<header>", bad, strings.Join(HeaderVars, ", $"))
	}
	return nil
}

// headerValue writes a validated value as a quoted nginx string. user is
// what $znas_user stands for in this server.
func headerValue(v, user string) string {
	v = reVar.ReplaceAllStringFunc(v, func(m string) string {
		if strings.Trim(m[1:], "{}") == "znas_user" {
			return user
		}
		return m
	})
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	return `"` + v + `"`
}
