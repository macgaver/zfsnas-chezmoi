package webproxy

// SHA-512-crypt ("$6$"), the crypt(3) scheme nginx's auth_basic understands
// through the system's crypt() — implemented from Ulrich Drepper's
// specification ("Unix crypt using SHA-256 and SHA-512", 2008), because the
// Go standard library has no crypt(3). Verified against the specification's
// test vectors in shacrypt_test.go.
//
// Why not bcrypt: nginx checks Basic Auth on every request, and a photo
// gallery makes hundreds of them; bcrypt would cost ~50–100 ms each. The
// default 5000 rounds cost a few milliseconds. Online guessing is held back
// by the auto-ban, not by the hash.

import (
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"errors"
	"strconv"
	"strings"
)

const (
	shaCryptDefaultRounds = 5000
	shaCryptMinRounds     = 1000
	shaCryptMaxRounds     = 999999999
	cryptAlphabet         = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

// HashPassword returns a "$6$<salt>$<hash>" string for an htpasswd file.
func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	rb := make([]byte, 16)
	if _, err := rand.Read(rb); err != nil {
		return "", err
	}
	for i := range salt {
		salt[i] = cryptAlphabet[int(rb[i])%len(cryptAlphabet)]
	}
	return sha512Crypt([]byte(password), salt, shaCryptDefaultRounds, false), nil
}

// CheckPassword verifies a password against a "$6$…" string.
func CheckPassword(password, hash string) bool {
	salt, rounds, explicit, err := parseSHA512Crypt(hash)
	if err != nil {
		return false
	}
	got := sha512Crypt([]byte(password), salt, rounds, explicit)
	return subtle.ConstantTimeCompare([]byte(got), []byte(hash)) == 1
}

func parseSHA512Crypt(h string) (salt []byte, rounds int, explicit bool, err error) {
	rest, ok := strings.CutPrefix(h, "$6$")
	if !ok {
		return nil, 0, false, errors.New("not a SHA-512-crypt string")
	}
	rounds = shaCryptDefaultRounds
	if r, ok := strings.CutPrefix(rest, "rounds="); ok {
		i := strings.IndexByte(r, '$')
		if i < 0 {
			return nil, 0, false, errors.New("bad rounds")
		}
		n, err := strconv.Atoi(r[:i])
		if err != nil {
			return nil, 0, false, err
		}
		rounds, explicit, rest = clampRounds(n), true, r[i+1:]
	}
	i := strings.IndexByte(rest, '$')
	if i < 0 {
		return nil, 0, false, errors.New("missing hash")
	}
	salt = []byte(rest[:i])
	if len(salt) > 16 {
		salt = salt[:16]
	}
	return salt, rounds, explicit, nil
}

func clampRounds(n int) int {
	if n < shaCryptMinRounds {
		return shaCryptMinRounds
	}
	if n > shaCryptMaxRounds {
		return shaCryptMaxRounds
	}
	return n
}

// sha512Crypt is the algorithm, steps numbered as in the specification.
func sha512Crypt(pw, salt []byte, rounds int, explicitRounds bool) string {
	if len(salt) > 16 {
		salt = salt[:16]
	}
	// Digest B (steps 4–8).
	b := sha512.New()
	b.Write(pw)
	b.Write(salt)
	b.Write(pw)
	sumB := b.Sum(nil)

	// Digest A (steps 1–3, 9–12).
	a := sha512.New()
	a.Write(pw)
	a.Write(salt)
	for n := len(pw); n > 0; n -= 64 {
		if n > 64 {
			a.Write(sumB)
		} else {
			a.Write(sumB[:n])
		}
	}
	for n := len(pw); n > 0; n >>= 1 {
		if n&1 != 0 {
			a.Write(sumB)
		} else {
			a.Write(pw)
		}
	}
	sumA := a.Sum(nil)

	// P (steps 13–16).
	dp := sha512.New()
	for i := 0; i < len(pw); i++ {
		dp.Write(pw)
	}
	sumDP := dp.Sum(nil)
	p := make([]byte, 0, len(pw))
	for n := len(pw); n > 0; n -= 64 {
		if n > 64 {
			p = append(p, sumDP...)
		} else {
			p = append(p, sumDP[:n]...)
		}
	}

	// S (steps 17–20).
	ds := sha512.New()
	for i := 0; i < 16+int(sumA[0]); i++ {
		ds.Write(salt)
	}
	sumDS := ds.Sum(nil)
	s := make([]byte, 0, len(salt))
	for n := len(salt); n > 0; n -= 64 {
		if n > 64 {
			s = append(s, sumDS...)
		} else {
			s = append(s, sumDS[:n]...)
		}
	}

	// Rounds (step 21).
	c := sumA
	for i := 0; i < rounds; i++ {
		h := sha512.New()
		if i&1 != 0 {
			h.Write(p)
		} else {
			h.Write(c)
		}
		if i%3 != 0 {
			h.Write(s)
		}
		if i%7 != 0 {
			h.Write(p)
		}
		if i&1 != 0 {
			h.Write(c)
		} else {
			h.Write(p)
		}
		c = h.Sum(nil)
	}

	// Output (step 22).
	var out strings.Builder
	out.WriteString("$6$")
	if explicitRounds {
		out.WriteString("rounds=" + strconv.Itoa(rounds) + "$")
	}
	out.Write(salt)
	out.WriteByte('$')
	order := [][3]int{
		{0, 21, 42}, {22, 43, 1}, {44, 2, 23}, {3, 24, 45}, {25, 46, 4}, {47, 5, 26}, {6, 27, 48},
		{28, 49, 7}, {50, 8, 29}, {9, 30, 51}, {31, 52, 10}, {53, 11, 32}, {12, 33, 54}, {34, 55, 13},
		{56, 14, 35}, {15, 36, 57}, {37, 58, 16}, {59, 17, 38}, {18, 39, 60}, {40, 61, 19}, {62, 20, 41},
	}
	for _, o := range order {
		b64From24(&out, c[o[0]], c[o[1]], c[o[2]], 4)
	}
	b64From24(&out, 0, 0, c[63], 2)
	return out.String()
}

func b64From24(out *strings.Builder, b2, b1, b0 byte, n int) {
	w := uint(b2)<<16 | uint(b1)<<8 | uint(b0)
	for i := 0; i < n; i++ {
		out.WriteByte(cryptAlphabet[w&0x3f])
		w >>= 6
	}
}
