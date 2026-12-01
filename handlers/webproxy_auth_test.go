package handlers

import "testing"

func TestWPRedirectStaysLocal(t *testing.T) {
	for in, want := range map[string]string{
		"/photos?a=1&b=2": "/photos?a=1&b=2", "": "/", "https://evil.example/": "/", "//evil.example/": "/",
		"/\\evil.example": "/", "/__auth/login": "/", "/x\r\nSet-Cookie: a=b": "/", "javascript:alert(1)": "/",
	} {
		if got := wpRedirect(in); got != want {
			t.Errorf("wpRedirect(%q) = %q, want %q", in, got, want)
		}
	}
}
