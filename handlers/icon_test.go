package handlers

import (
	"bytes"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func readStatic(name string) ([]byte, error) { return os.ReadFile(filepath.Join("..", "static", name)) }

// The tab icons need transparent corners: a JPEG, or a PNG without alpha,
// draws white corners around the rounded tile on a dark tab bar.
func TestTabIconsHaveTransparentCorners(t *testing.T) {
	for _, n := range []string{"16", "32", "48", "64", "192"} {
		data, err := readStatic("favicon-" + n + ".png")
		if err != nil {
			t.Fatal(err)
		}
		img, err := png.Decode(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("favicon-%s.png: %v", n, err)
		}
		b := img.Bounds()
		for _, p := range [][2]int{{b.Min.X, b.Min.Y}, {b.Max.X - 1, b.Min.Y}, {b.Min.X, b.Max.Y - 1}, {b.Max.X - 1, b.Max.Y - 1}} {
			if _, _, _, a := img.At(p[0], p[1]).RGBA(); a != 0 {
				t.Errorf("favicon-%s.png: corner %v is not transparent (alpha %d)", n, p, a>>8)
			}
		}
	}
}

// Every page points at the PNG icons, never at the old JPEG or SVG.
func TestPagesUsePNGIcons(t *testing.T) {
	old := regexp.MustCompile(`rel="(icon|apple-touch-icon)"[^>]*favicon\.(jpg|svg)`)
	for _, page := range []string{"index.html", "login.html", "setup.html"} {
		data, err := readStatic(page)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(data, []byte(`href="/static/favicon-32.png"`)) {
			t.Errorf("%s does not link favicon-32.png", page)
		}
		if m := old.Find(data); m != nil {
			t.Errorf("%s still links an old icon: %s", page, m)
		}
	}
}

func TestFaviconRoutesServePNG(t *testing.T) {
	for path, h := range map[string]http.HandlerFunc{
		"/favicon.ico":          HandleFavicon(readStatic),
		"/apple-touch-icon.png": HandleAppleTouchIcon(readStatic),
	} {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/png" {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Header().Get("Content-Type"))
		}
		if _, err := png.Decode(rec.Body); err != nil {
			t.Fatalf("%s: not a PNG: %v", path, err)
		}
	}
}
