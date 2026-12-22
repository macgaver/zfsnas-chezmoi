package handlers

import (
	"strings"
	"testing"

	"zfsnas/internal/scheduler"
)

func TestCheckPolicyDestinations(t *testing.T) {
	keep := func(id, ds, label string, n int, rec bool) scheduler.Policy {
		return scheduler.Policy{ID: id, Dataset: ds, Label: label, Recursive: rec, LocalReplEnabled: true, LocalReplDataset: "back/x", LocalReplRetention: n}
	}
	for _, tc := range []struct {
		name  string
		p     scheduler.Policy
		other scheduler.Policy
		want  string
	}{
		{"alone", keep("1", "tank/a", "auto", 5, false), keep("1", "tank/a", "auto", 5, false), ""},
		{"same label, p prunes", keep("1", "tank/a", "auto", 5, false), keep("2", "tank/a", "auto", 0, false), "Keep on destination"},
		{"same label, the other prunes", keep("1", "tank/a", "auto", 0, false), keep("2", "tank/a", "", 5, false), "different label"},
		{"same label, nobody prunes", keep("1", "tank/a", "auto", 0, false), keep("2", "tank/a", "auto", 0, false), ""},
		{"other label", keep("1", "tank/a", "auto", 5, false), keep("2", "tank/a", "auto-weekly", 5, false), ""},
		{"other dataset", keep("1", "tank/a", "auto", 5, false), keep("2", "tank/ab", "auto", 5, true), ""},
		{"recursive parent, same label", keep("1", "tank/a", "auto", 5, false), keep("2", "tank", "auto", 0, true), "Keep on destination"},
		{"destination holds the source", scheduler.Policy{ID: "1", Dataset: "tank/b/data", LocalReplEnabled: true, LocalReplDataset: "tank/b"}, keep("2", "x/y", "z", 0, false), "is or contains the source"},
	} {
		got := checkPolicyDestinations(&tc.p, []scheduler.Policy{tc.other})
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
}
