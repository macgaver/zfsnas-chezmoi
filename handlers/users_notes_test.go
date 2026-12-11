package handlers

import "testing"

func TestJoinUserNotes(t *testing.T) {
	cases := []struct {
		in   []string
		want string
	}{
		{nil, ""},
		{[]string{"", ""}, ""},
		{[]string{"", "the home folder could not be created: x"}, "the home folder could not be created: x"},
		{[]string{"SSH login could not be enabled: y", "the home folder could not be created: x"},
			"SSH login could not be enabled: y; the home folder could not be created: x"},
	}
	for _, c := range cases {
		if got := joinUserNotes(c.in...); got != c.want {
			t.Errorf("joinUserNotes(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
