package acme

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGandi(t *testing.T) {
	var mu sync.Mutex
	vals := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer pat" {
			w.WriteHeader(403)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/domains/example.com":
			io.WriteString(w, `{"fqdn":"example.com"}`)
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/domains/") && !strings.Contains(r.URL.Path, "/records/"):
			w.WriteHeader(404)
			io.WriteString(w, `{}`)
		case r.URL.Path == "/domains/example.com/records/_acme-challenge.photos/TXT":
			switch r.Method {
			case "GET":
				if len(vals) == 0 {
					w.WriteHeader(404)
					io.WriteString(w, `{}`)
					return
				}
				json.NewEncoder(w).Encode(map[string]any{"rrset_values": vals})
			case "PUT":
				var b struct {
					V []string `json:"rrset_values"`
				}
				json.NewDecoder(r.Body).Decode(&b)
				vals = b.V
				io.WriteString(w, `{}`)
			case "DELETE":
				vals = []string{}
				w.WriteHeader(204)
			}
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	g := &Gandi{Token: "pat", BaseURL: srv.URL}
	ctx := context.Background()
	fq := "_acme-challenge.photos.example.com"
	if err := g.SetTXT(ctx, fq, "a"); err != nil {
		t.Fatal(err)
	}
	g.SetTXT(ctx, fq, "b")
	if len(vals) != 2 {
		t.Fatalf("values %v", vals)
	}
	g.ClearTXT(ctx, fq, "a")
	g.ClearTXT(ctx, fq, "b")
	if len(vals) != 0 {
		t.Fatalf("not cleared: %v", vals)
	}
	if err := (&Gandi{Token: "bad", BaseURL: srv.URL}).SetTXT(ctx, fq, "x"); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("bad token: %v", err)
	}
}

func TestOVHSignature(t *testing.T) {
	var got []string
	var records = map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts := r.Header.Get("X-Ovh-Timestamp")
		u := "http://" + r.Host + r.URL.RequestURI()
		sum := sha1.Sum([]byte(strings.Join([]string{"AS", "CK", r.Method, u, string(body), ts}, "+")))
		if r.Header.Get("X-Ovh-Signature") != "$1$"+hex.EncodeToString(sum[:]) || r.Header.Get("X-Ovh-Application") != "AK" {
			w.WriteHeader(403)
			io.WriteString(w, `{"message":"bad signature"}`)
			return
		}
		got = append(got, r.Method+" "+r.URL.Path)
		switch {
		case r.URL.Path == "/domain/zone" && r.Method == "GET":
			io.WriteString(w, `["example.com","sub.example.com"]`)
		case strings.HasSuffix(r.URL.Path, "/record") && r.Method == "POST":
			var b map[string]any
			json.Unmarshal(body, &b)
			records["7"] = b["subDomain"].(string) + "=" + b["target"].(string)
			io.WriteString(w, `{}`)
		case strings.HasSuffix(r.URL.Path, "/record") && r.Method == "GET":
			io.WriteString(w, `[7]`)
		case strings.HasSuffix(r.URL.Path, "/record/7") && r.Method == "GET":
			json.NewEncoder(w).Encode(map[string]string{"target": strings.SplitN(records["7"], "=", 2)[1]})
		case strings.HasSuffix(r.URL.Path, "/record/7") && r.Method == "DELETE":
			delete(records, "7")
			io.WriteString(w, `null`)
		default:
			io.WriteString(w, `null`)
		}
	}))
	defer srv.Close()
	o := &OVH{AppKey: "AK", AppSecret: "AS", ConsumerKey: "CK", BaseURL: srv.URL}
	ctx := context.Background()
	if err := o.SetTXT(ctx, "_acme-challenge.photos.sub.example.com", "v1"); err != nil {
		t.Fatal(err)
	}
	if records["7"] != "_acme-challenge.photos=v1" {
		t.Errorf("record in the longest matching zone: %v", records)
	}
	if err := o.ClearTXT(ctx, "_acme-challenge.photos.sub.example.com", "v1"); err != nil || len(records) != 0 {
		t.Errorf("clear: %v %v", err, records)
	}
	if !strings.Contains(strings.Join(got, ","), "POST /domain/zone/sub.example.com/refresh") {
		t.Errorf("zone must be refreshed: %v", got)
	}
}

// verifyTSIG is an independent parser: it finds the TSIG record and
// recomputes the HMAC (RFC 8945) over the message without it.
func verifyTSIG(t *testing.T, msg []byte, secret []byte) (owner string, class uint16, value string) {
	t.Helper()
	readName := func(off int) (string, int) {
		var labels []string
		for msg[off] != 0 {
			l := int(msg[off])
			labels = append(labels, string(msg[off+1:off+1+l]))
			off += 1 + l
		}
		return strings.Join(labels, "."), off + 1
	}
	if op := (binary.BigEndian.Uint16(msg[2:]) >> 11) & 0xF; op != 5 {
		t.Fatalf("opcode %d, want UPDATE (5)", op)
	}
	_, off := readName(12)
	off += 4 // zone type/class
	owner, off = readName(off)
	rtype := binary.BigEndian.Uint16(msg[off:])
	class = binary.BigEndian.Uint16(msg[off+2:])
	rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
	rd := msg[off+10 : off+10+rdlen]
	if rtype != 16 {
		t.Fatalf("type %d", rtype)
	}
	value = string(rd[1 : 1+int(rd[0])])
	tsigStart := off + 10 + rdlen
	keyName, p := readName(tsigStart)
	if binary.BigEndian.Uint16(msg[p:]) != 250 {
		t.Fatal("no TSIG")
	}
	p += 8
	tsrd := msg[p+2:]
	algName, ap := func() (string, int) { n, o := readName(p + 2); return n, o - (p + 2) }()
	timeB := tsrd[ap : ap+6]
	macLen := int(binary.BigEndian.Uint16(tsrd[ap+8:]))
	mac := tsrd[ap+10 : ap+10+macLen]
	unsigned := append([]byte(nil), msg[:tsigStart]...)
	binary.BigEndian.PutUint16(unsigned[10:], binary.BigEndian.Uint16(unsigned[10:])-1)
	kw, _ := dnsName(keyName)
	aw, _ := dnsName(algName)
	var vars []byte
	vars = append(vars, kw...)
	vars = binary.BigEndian.AppendUint16(vars, 255)
	vars = binary.BigEndian.AppendUint32(vars, 0)
	vars = append(vars, aw...)
	vars = append(vars, timeB...)
	vars = binary.BigEndian.AppendUint16(vars, 300)
	vars = binary.BigEndian.AppendUint16(vars, 0)
	vars = binary.BigEndian.AppendUint16(vars, 0)
	h := hmac.New(sha256.New, secret)
	h.Write(unsigned)
	h.Write(vars)
	if algName != "hmac-sha256" || !hmac.Equal(h.Sum(nil), mac) {
		t.Fatalf("TSIG MAC does not verify (alg %s)", algName)
	}
	return owner, class, value
}

func TestRFC2136(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	type upd struct {
		owner string
		class uint16
		value string
	}
	seen := make(chan upd, 4)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			msg := append([]byte(nil), buf[:n]...)
			o, c, v := verifyTSIG(t, msg, secret)
			seen <- upd{o, c, v}
			resp := append([]byte(nil), msg[:12]...)
			binary.BigEndian.PutUint16(resp[2:], 0x8000|5<<11) // response, NOERROR
			pc.WriteTo(resp, addr)
		}
	}()
	r := &RFC2136{Server: pc.LocalAddr().String(), Zone: "home.example.com", KeyName: "znas-key",
		Secret: base64.StdEncoding.EncodeToString(secret), now: func() time.Time { return time.Unix(1796090000, 0) }}
	ctx := context.Background()
	if err := r.SetTXT(ctx, "_acme-challenge.photos.home.example.com", "tok123"); err != nil {
		t.Fatal(err)
	}
	if u := <-seen; u.owner != "_acme-challenge.photos.home.example.com" || u.class != 1 || u.value != "tok123" {
		t.Errorf("add: %+v", u)
	}
	if err := r.ClearTXT(ctx, "_acme-challenge.photos.home.example.com", "tok123"); err != nil {
		t.Fatal(err)
	}
	if u := <-seen; u.class != 254 {
		t.Errorf("delete must use class NONE: %+v", u)
	}
	if _, err := r.buildUpdate("_acme-challenge.other.org", "x", false, 1); err == nil {
		t.Error("names outside the zone must be refused")
	}
}

func TestRFC2136Refused(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer pc.Close()
	go func() {
		buf := make([]byte, 4096)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		resp := append([]byte(nil), buf[:12]...)
		binary.BigEndian.PutUint16(resp[2:], 0x8000|5<<11|5) // REFUSED
		_ = n
		pc.WriteTo(resp, addr)
	}()
	r := &RFC2136{Server: pc.LocalAddr().String(), Zone: "example.com", KeyName: "k", Secret: base64.StdEncoding.EncodeToString([]byte("k"))}
	err := r.SetTXT(context.Background(), "_acme-challenge.x.example.com", "v")
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("REFUSED must be explained: %v", err)
	}
}
