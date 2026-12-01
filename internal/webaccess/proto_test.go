package webaccess

import (
	"testing"
	"time"
)

func TestVisitCountsPlainHTTP(t *testing.T) {
	vs := NewVisits()
	t0 := time.Unix(1800000000, 0)
	vs.Add(&Event{Time: t0, IP: "203.0.113.9", UA: "x", Host: "photos", Status: 301})                                  // port 80 redirect
	vs.Add(&Event{Time: t0.Add(time.Second), IP: "203.0.113.9", UA: "x", Host: "photos", Status: 200, TLS: "TLSv1.3"}) // then HTTPS
	v := vs.Open()[0]
	if v.Req != 2 || v.HTTP != 1 {
		t.Fatalf("req %d http %d", v.Req, v.HTTP)
	}
	e := &Event{TLS: "TLSv1.3"}
	if !e.MatchProto("https") || e.MatchProto("http") || !e.MatchProto("") {
		t.Fatal("https event")
	}
	e.TLS = ""
	if e.MatchProto("https") || !e.MatchProto("http") || !e.MatchProto("") {
		t.Fatal("plain http event")
	}
}
