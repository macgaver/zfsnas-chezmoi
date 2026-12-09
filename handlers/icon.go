package handlers

import (
	"net/http"
)

// HandleAppleTouchIcon serves the iOS/iPadOS home-screen icon: an opaque
// square PNG, which iOS rounds itself.
func HandleAppleTouchIcon(readFile func(string) ([]byte, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := readFile("apple-touch-icon.png")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(data) //nolint:errcheck
	}
}

// HandleFavicon answers /favicon.ico with the 48 px PNG tab icon. Every
// current browser accepts a PNG under that name.
func HandleFavicon(readFile func(string) ([]byte, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := readFile("favicon-48.png")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(data) //nolint:errcheck
	}
}
