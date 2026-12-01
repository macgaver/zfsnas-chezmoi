package acme

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// recStore is a fake DNS zone "example.com": TXT values by record name
// relative to the zone ("_acme-challenge.photos").
type recStore struct {
	mu   sync.Mutex
	next int
	recs map[int][2]string // id → {name, value}
}

func newStore() *recStore { return &recStore{recs: map[int][2]string{}} }

func (s *recStore) add(name, val string) int {
	s.next++
	s.recs[s.next] = [2]string{name, val}
	return s.next
}

func (s *recStore) count() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.recs) }

const testFQDN = "_acme-challenge.photos.example.com"

// roundTrip publishes then removes a value and checks the fake zone saw it.
func roundTrip(t *testing.T, p DNSProvider, st *recStore, wantName, wantVal string) {
	t.Helper()
	ctx := context.Background()
	if err := p.SetTXT(ctx, testFQDN, "v1"); err != nil {
		t.Fatalf("SetTXT: %v", err)
	}
	st.mu.Lock()
	found := false
	for _, r := range st.recs {
		if r[0] == wantName && r[1] == wantVal {
			found = true
		}
	}
	st.mu.Unlock()
	if !found {
		t.Fatalf("record %s=%s not created: %v", wantName, wantVal, st.recs)
	}
	if err := p.ClearTXT(ctx, testFQDN, "v1"); err != nil {
		t.Fatalf("ClearTXT: %v", err)
	}
	if n := st.count(); n != 0 {
		t.Fatalf("%d record(s) left after ClearTXT: %v", n, st.recs)
	}
}

func TestZoneCandidates(t *testing.T) {
	got := zoneCandidates("_acme-challenge.a.example.com.")
	if len(got) != 2 || got[0] != [2]string{"a.example.com", "_acme-challenge"} || got[1] != [2]string{"example.com", "_acme-challenge.a"} {
		t.Fatalf("got %v", got)
	}
}

func TestPorkbun(t *testing.T) {
	st := newStore()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		defer st.mu.Unlock()
		var b map[string]string
		json.NewDecoder(r.Body).Decode(&b)
		if b["apikey"] != "pk" || b["secretapikey"] != "sk" {
			w.WriteHeader(400)
			io.WriteString(w, `{"status":"ERROR","message":"Invalid API key."}`)
			return
		}
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
		if len(parts) < 3 || parts[2] != "example.com" {
			w.WriteHeader(400)
			io.WriteString(w, `{"status":"ERROR","message":"Domain is not opted in to API access."}`)
			return
		}
		switch parts[1] {
		case "create":
			if b["type"] != "TXT" {
				w.WriteHeader(400)
				return
			}
			fmt.Fprintf(w, `{"status":"SUCCESS","id":%d}`, st.add(b["name"], b["content"]))
		case "retrieveByNameType":
			var recs []map[string]string
			for id, rr := range st.recs {
				if rr[0] == parts[4] {
					recs = append(recs, map[string]string{"id": fmt.Sprint(id), "name": rr[0] + ".example.com", "type": "TXT", "content": rr[1]})
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"status": "SUCCESS", "records": recs})
		case "delete":
			var id int
			fmt.Sscan(parts[3], &id)
			delete(st.recs, id)
			io.WriteString(w, `{"status":"SUCCESS"}`)
		}
	}))
	defer srv.Close()
	roundTrip(t, &Porkbun{APIKey: "pk", SecretKey: "sk", BaseURL: srv.URL}, st, "_acme-challenge.photos", "v1")
	if err := (&Porkbun{APIKey: "bad", SecretKey: "sk", BaseURL: srv.URL}).SetTXT(context.Background(), testFQDN, "x"); err == nil || !strings.Contains(err.Error(), "Invalid API key") {
		t.Fatalf("bad key: %v", err)
	}
}

// restZone serves the common "GET zone / POST record / GET records /
// DELETE record" shape of DigitalOcean, Linode and Vultr.
func TestDigitalOceanLinodeVultr(t *testing.T) {
	for _, kind := range []string{"do", "linode", "vultr"} {
		t.Run(kind, func(t *testing.T) {
			st := newStore()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				st.mu.Lock()
				defer st.mu.Unlock()
				if r.Header.Get("Authorization") != "Bearer tok" {
					w.WriteHeader(401)
					io.WriteString(w, `{"message":"unauthorized"}`)
					return
				}
				p := r.URL.Path
				switch {
				case kind == "linode" && r.Method == "GET" && p == "/domains":
					var f map[string]string
					json.Unmarshal([]byte(r.Header.Get("X-Filter")), &f)
					data := []map[string]any{}
					if f["domain"] == "example.com" {
						data = append(data, map[string]any{"id": 7, "domain": "example.com"})
					}
					json.NewEncoder(w).Encode(map[string]any{"data": data})
				case kind != "linode" && r.Method == "GET" && strings.HasPrefix(p, "/domains/") && !strings.Contains(p, "/records"):
					if p != "/domains/example.com" {
						w.WriteHeader(404)
						io.WriteString(w, `{}`)
						return
					}
					io.WriteString(w, `{}`)
				case r.Method == "POST":
					var b map[string]any
					json.NewDecoder(r.Body).Decode(&b)
					val := fmt.Sprint(b["data"])
					if kind == "linode" {
						val = fmt.Sprint(b["target"])
					}
					st.add(fmt.Sprint(b["name"]), val)
					io.WriteString(w, `{}`)
				case r.Method == "GET":
					var out []map[string]any
					for id, rr := range st.recs {
						switch kind {
						case "do":
							if r.URL.Query().Get("name") == rr[0]+".example.com" {
								out = append(out, map[string]any{"id": id, "type": "TXT", "name": rr[0], "data": rr[1]})
							}
						case "linode":
							out = append(out, map[string]any{"id": id, "type": "TXT", "name": rr[0], "target": rr[1]})
						case "vultr":
							out = append(out, map[string]any{"id": fmt.Sprint(id), "type": "TXT", "name": rr[0], "data": rr[1]})
						}
					}
					key := map[string]string{"do": "domain_records", "linode": "data", "vultr": "records"}[kind]
					json.NewEncoder(w).Encode(map[string]any{key: out})
				case r.Method == "DELETE":
					var id int
					fmt.Sscan(p[strings.LastIndex(p, "/")+1:], &id)
					delete(st.recs, id)
					w.WriteHeader(204)
				}
			}))
			defer srv.Close()
			switch kind {
			case "do":
				roundTrip(t, &DigitalOcean{Token: "tok", BaseURL: srv.URL}, st, "_acme-challenge.photos", "v1")
			case "linode":
				roundTrip(t, &Linode{Token: "tok", BaseURL: srv.URL}, st, "_acme-challenge.photos", "v1")
			case "vultr":
				roundTrip(t, &Vultr{Token: "tok", BaseURL: srv.URL}, st, "_acme-challenge.photos", `"v1"`)
			}
		})
	}
}

func TestHetzner(t *testing.T) {
	st := newStore()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		defer st.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/zones":
			z := []map[string]any{}
			if r.URL.Query().Get("name") == "example.com" {
				z = append(z, map[string]any{"id": 1, "name": "example.com"})
			}
			json.NewEncoder(w).Encode(map[string]any{"zones": z})
		case r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/zones/example.com/rrsets/_acme-challenge.photos/TXT/actions/"):
			var b struct {
				Records []struct{ Value string } `json:"records"`
			}
			json.NewDecoder(r.Body).Decode(&b)
			for _, v := range b.Records {
				if strings.HasSuffix(r.URL.Path, "add_records") {
					st.add("_acme-challenge.photos", v.Value)
				} else {
					for id, rr := range st.recs {
						if rr[1] == v.Value {
							delete(st.recs, id)
						}
					}
				}
			}
			io.WriteString(w, `{"action":{"id":1,"status":"running"}}`)
		default:
			w.WriteHeader(404)
			io.WriteString(w, `{}`)
		}
	}))
	defer srv.Close()
	roundTrip(t, &Hetzner{Token: "tok", BaseURL: srv.URL}, st, "_acme-challenge.photos", `"v1"`)
}

func TestDynu(t *testing.T) {
	st := newStore()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		defer st.mu.Unlock()
		if r.Header.Get("API-Key") != "k" {
			w.WriteHeader(401)
			return
		}
		switch {
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/dns/getroot/"):
			io.WriteString(w, `{"id":42,"domainName":"example.com","hostname":"_acme-challenge.photos.example.com","node":"_acme-challenge.photos"}`)
		case r.Method == "POST" && r.URL.Path == "/dns/42/record":
			var b map[string]any
			json.NewDecoder(r.Body).Decode(&b)
			st.add(fmt.Sprint(b["nodeName"]), fmt.Sprint(b["textData"]))
			io.WriteString(w, `{}`)
		case r.Method == "GET" && r.URL.Path == "/dns/42/record":
			var out []map[string]any
			for id, rr := range st.recs {
				out = append(out, map[string]any{"id": id, "nodeName": rr[0], "recordType": "TXT", "textData": rr[1]})
			}
			json.NewEncoder(w).Encode(map[string]any{"dnsRecords": out})
		case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/dns/42/record/"):
			var id int
			fmt.Sscan(strings.TrimPrefix(r.URL.Path, "/dns/42/record/"), &id)
			delete(st.recs, id)
			io.WriteString(w, `{}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	roundTrip(t, &Dynu{APIKey: "k", BaseURL: srv.URL}, st, "_acme-challenge.photos", "v1")
}

func TestRoute53(t *testing.T) {
	st := newStore()
	var sawAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		defer st.mu.Unlock()
		sawAuth = r.Header.Get("Authorization")
		if !strings.HasPrefix(sawAuth, "AWS4-HMAC-SHA256 Credential=AKID/20261201/us-east-1/route53/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=") {
			w.WriteHeader(403)
			io.WriteString(w, `<ErrorResponse><Error><Message>bad signature</Message></Error></ErrorResponse>`)
			return
		}
		switch {
		case r.URL.Path == "/2013-04-01/hostedzonesbyname":
			if r.URL.Query().Get("dnsname") == "example.com" {
				io.WriteString(w, `<ListHostedZonesByNameResponse><HostedZones><HostedZone><Id>/hostedzone/Z1</Id><Name>example.com.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone></HostedZones></ListHostedZonesByNameResponse>`)
			} else {
				io.WriteString(w, `<ListHostedZonesByNameResponse><HostedZones></HostedZones></ListHostedZonesByNameResponse>`)
			}
		case r.URL.Path == "/2013-04-01/hostedzone/Z1/rrset" && r.Method == "GET":
			var vals []string
			for _, rr := range st.recs {
				vals = append(vals, "<ResourceRecord><Value>"+rr[1]+"</Value></ResourceRecord>")
			}
			if len(vals) == 0 {
				io.WriteString(w, `<ListResourceRecordSetsResponse><ResourceRecordSets></ResourceRecordSets></ListResourceRecordSetsResponse>`)
				return
			}
			io.WriteString(w, `<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>_acme-challenge.photos.example.com.</Name><Type>TXT</Type><TTL>60</TTL><ResourceRecords>`+strings.Join(vals, "")+`</ResourceRecords></ResourceRecordSet></ResourceRecordSets></ListResourceRecordSetsResponse>`)
		case r.URL.Path == "/2013-04-01/hostedzone/Z1/rrset" && r.Method == "POST":
			var b struct {
				Changes []struct {
					Action string   `xml:"Action"`
					Values []string `xml:"ResourceRecordSet>ResourceRecords>ResourceRecord>Value"`
				} `xml:"ChangeBatch>Changes>Change"`
			}
			xml.NewDecoder(r.Body).Decode(&b)
			st.recs = map[int][2]string{}
			if b.Changes[0].Action == "UPSERT" {
				for _, v := range b.Changes[0].Values {
					st.add("_acme-challenge.photos", v)
				}
			}
			io.WriteString(w, `<ChangeResourceRecordSetsResponse/>`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	fixed := func() time.Time { return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC) }
	roundTrip(t, &Route53{AccessKey: "AKID", SecretKey: "s", BaseURL: srv.URL, now: fixed}, st, "_acme-challenge.photos", `"v1"`)
}

// The documented SigV4 example (IAM ListUsers, AWS docs) checks the signer.
func TestAWSSigningKey(t *testing.T) {
	k := hmacSHA256([]byte("AWS4wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"), "20150830")
	k = hmacSHA256(k, "us-east-1")
	k = hmacSHA256(k, "iam")
	k = hmacSHA256(k, "aws4_request")
	if got := fmt.Sprintf("%x", k); got != "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9" {
		t.Fatalf("signing key %s", got)
	}
}

func TestCheckAlias(t *testing.T) {
	ctx := context.Background()
	cname := func(m map[string]string) func(context.Context, string) (string, error) {
		return func(_ context.Context, h string) (string, error) {
			if v, ok := m[h]; ok {
				return v, nil
			}
			return "", &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
		}
	}
	rec := "_acme-challenge.chezmoi.ca"
	if err := CheckAlias(ctx, rec, "acme.duckdns.org", cname(map[string]string{rec: "acme.duckdns.org."})); err != nil {
		t.Fatalf("good CNAME refused: %v", err)
	}
	err := CheckAlias(ctx, rec, "acme.duckdns.org", cname(nil))
	if err == nil || !strings.Contains(err.Error(), "_acme-challenge.chezmoi.ca  CNAME  acme.duckdns.org") {
		t.Fatalf("missing CNAME: %v", err)
	}
	if err := CheckAlias(ctx, rec, "acme.duckdns.org", cname(map[string]string{rec: "other.example.org."})); err == nil || !strings.Contains(err.Error(), "points to other.example.org") {
		t.Fatalf("wrong CNAME: %v", err)
	}
	// DNS unreachable: cannot tell, let the CA check.
	if err := CheckAlias(ctx, rec, "a.duckdns.org", func(context.Context, string) (string, error) {
		return "", &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	}); err != nil {
		t.Fatalf("timeout should not block: %v", err)
	}
}

type aliasProvider struct{ set, cleared []string }

func (m *aliasProvider) SetTXT(_ context.Context, fqdn, v string) error {
	m.set = append(m.set, fqdn+"="+v)
	return nil
}
func (m *aliasProvider) ClearTXT(_ context.Context, fqdn, v string) error {
	m.cleared = append(m.cleared, fqdn+"="+v)
	return nil
}

func TestDNSSolverAlias(t *testing.T) {
	m := &aliasProvider{}
	s := &DNSSolver{Provider: m, Alias: "acme.duckdns.org", Timeout: time.Millisecond,
		Visible:     func(context.Context, string, string) (bool, error) { return false, errors.New("no DNS") },
		LookupCNAME: func(context.Context, string) (string, error) { return "acme.duckdns.org.", nil }}
	if err := s.Present(context.Background(), "*.chezmoi.ca", "", "val"); err != nil {
		t.Fatal(err)
	}
	s.CleanUp(context.Background(), "*.chezmoi.ca", "", "val")
	if len(m.set) != 1 || m.set[0] != "acme.duckdns.org=val" || m.cleared[0] != "acme.duckdns.org=val" {
		t.Fatalf("written at %v / %v, want the alias", m.set, m.cleared)
	}
	s.LookupCNAME = func(_ context.Context, h string) (string, error) { return h + ".", nil }
	if err := s.Present(context.Background(), "chezmoi.ca", "", "v2"); err == nil {
		t.Fatal("missing CNAME must stop before writing")
	}
}
