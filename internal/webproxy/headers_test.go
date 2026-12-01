package webproxy

import (
	"strings"
	"testing"
)

func TestRenderCompatibilityAndHeaders(t *testing.T) {
	c := sampleConfig()
	for i := range c.Hosts {
		switch c.Hosts[i].ID {
		case "photos": // Basic Auth group
			c.Hosts[i].Options.DisableChunked = true
			c.Hosts[i].Options.ForceHTTP11 = true
			c.Hosts[i].Options.Headers = []Header{
				{Name: "Host", Value: "$host"},
				{Name: "X-Forwarded-For", Value: "$proxy_add_x_forwarded_for"},
				{Name: "X-Forwarded-Proto", Value: "$scheme"},
				{Name: "X-WEBAUTH-USER", Value: "$znas_user"},
				{Name: "Authorization", Value: "Basic YWxlbWF5OmNlbn", Secret: true},
				{Name: "X-Note", Value: `say "hi" \ ok`},
			}
		case "nas":
			c.Hosts[i].Options.Headers = []Header{{Name: "X-WEBAUTH-USER", Value: "admin"}}
		}
	}
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	r, err := Render(c, sampleEnv())
	if err != nil {
		t.Fatal(err)
	}
	photos, nas := r.Files["servers/photos.conf"], r.Files["servers/nas.conf"]
	for _, want := range []string{
		"http2 off;",
		"proxy_request_buffering on;\n        chunked_transfer_encoding off;",
		`proxy_set_header Host "$host";`,
		`proxy_set_header X-Forwarded-For "$proxy_add_x_forwarded_for";`,
		`proxy_set_header X-WEBAUTH-USER "${znas_bu_family_login}${znas_fuser}";`, // never the raw $remote_user
		`proxy_set_header Authorization "Basic YWxlbWF5OmNlbn";`,
		`proxy_set_header X-Note "say \"hi\" \\ ok";`,
		"proxy_set_header X-Real-IP $remote_addr;", // defaults not overridden stay
	} {
		if !strings.Contains(photos, want) {
			t.Errorf("photos: missing %q", want)
		}
	}
	for _, not := range []string{"proxy_set_header Host $host;", "proxy_set_header X-Forwarded-For $remote_addr;", "proxy_set_header Authorization $znas_ga_", "http2 on;"} {
		if strings.Contains(photos, not) {
			t.Errorf("photos: default %q should be replaced", not)
		}
	}
	if !strings.Contains(nas, "http2 on;") || !strings.Contains(nas, "proxy_request_buffering off;") || !strings.Contains(nas, `proxy_set_header X-WEBAUTH-USER "admin";`) {
		t.Errorf("nas: defaults + static header expected:\n%s", nas)
	}
}

func TestValidateHeaders(t *testing.T) {
	bad := map[string]Header{
		"not a valid header name":      {Name: "X Bad", Value: "x"},
		"managed by the proxy":         {Name: "Connection", Value: "close"},
		"line breaks":                  {Name: "X-A", Value: "a\";\n proxy_pass http://evil;"},
		"unknown variable $secret_var": {Name: "X-A", Value: "$secret_var"},
		"lone $":                       {Name: "X-A", Value: "5 $"},
	}
	for want, h := range bad {
		c := sampleConfig()
		c.Hosts[0].Options.Headers = []Header{h}
		err := Validate(c)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: want %q, got %v", h, want, err)
		}
	}
	c := sampleConfig()
	c.Hosts[0].Options.Headers = []Header{{Name: "X-A", Value: "${host}:$http_x_custom"}, {Name: "x-a", Value: "1"}}
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "listed twice") {
		t.Errorf("duplicate: %v", err)
	}
	c.Hosts[0].Options.Headers = c.Hosts[0].Options.Headers[:1]
	if err := Validate(c); err != nil {
		t.Errorf("${host} and $http_x_custom are fine: %v", err)
	}
}
