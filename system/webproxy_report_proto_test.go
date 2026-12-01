package system

import (
	"testing"

	"zfsnas/internal/webaccess"
)

func TestVisitProtoFilter(t *testing.T) {
	mixed := &webaccess.Visit{Req: 3, HTTP: 1}
	httpOnly := &webaccess.Visit{Req: 2, HTTP: 2}
	legacy := &webaccess.Visit{Req: 5} // recorded before HTTP was counted
	for _, c := range []struct {
		v     *webaccess.Visit
		proto string
		want  bool
	}{
		{mixed, "https", true}, {mixed, "http", true}, {mixed, "", true},
		{httpOnly, "https", false}, {httpOnly, "http", true}, {httpOnly, "", true},
		{legacy, "https", true}, {legacy, "http", false},
	} {
		if got := visitMatches(c.v, VisitFilter{Proto: c.proto}); got != c.want {
			t.Errorf("%+v proto %q: got %v", *c.v, c.proto, got)
		}
	}
}
