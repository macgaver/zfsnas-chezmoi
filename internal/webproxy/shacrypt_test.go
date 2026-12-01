package webproxy

import (
	"strings"
	"testing"
)

// Test vectors from Drepper's specification (SHA-512 part).
func TestSHA512CryptVectors(t *testing.T) {
	cases := []struct {
		salt, key, want string
		rounds          int
		explicit        bool
	}{
		{"saltstring", "Hello world!", "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1", 5000, false},
		{"saltstringsaltstring", "Hello world!", "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.", 10000, true},
		{"toolongsaltstring", "This is just a test", "$6$rounds=5000$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7oGDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0", 5000, true},
		{"roundstoolow", "the minimum number is still observed", "$6$rounds=1000$roundstoolow$kUMsbe306n21p9R.FRkW3IGn.S9NPN0x50YhH1xhLsPuWGsUSklZt58jaTfF4ZEQpyUNGc0dqbpBYYBaHHrsX.", 10, true},
	}
	for _, c := range cases {
		got := sha512Crypt([]byte(c.key), []byte(c.salt), clampRounds(c.rounds), c.explicit)
		if got != c.want {
			t.Errorf("salt %q:\n got  %s\n want %s", c.salt, got, c.want)
		}
		if !CheckPassword(c.key, c.want) {
			t.Errorf("CheckPassword failed for vector %q", c.salt)
		}
	}
}

func TestHashPasswordRoundTrip(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$6$") || !reHash.MatchString(h) {
		t.Fatalf("hash %q does not match what Validate accepts", h)
	}
	if !CheckPassword("correct horse battery", h) || CheckPassword("wrong", h) {
		t.Fatal("check")
	}
	h2, _ := HashPassword("correct horse battery")
	if h == h2 {
		t.Fatal("salts must differ")
	}
}
