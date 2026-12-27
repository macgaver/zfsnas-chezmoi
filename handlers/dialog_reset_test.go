package handlers

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The page's dialogs are written once and reused, so a button left on
// "Wiping…" by one use would still show it for the next disk. _watchDialogs
// puts the buttons back when a dialog closes; it follows the dialogs by id.
func TestReusedDialogsResetTheirButtons(t *testing.T) {
	b, err := os.ReadFile("../static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	for _, want := range []string{
		"document.querySelectorAll('.modal-backdrop[id]')",
		"document.addEventListener('DOMContentLoaded', _watchDialogs)",
		"if (hidden && !wasHidden) _dlgResetButtons(dlg);",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("index.html lost the dialog reset: %q", want)
		}
	}
	dialogs := regexp.MustCompile(`<div[^>]*class="[^"]*\bmodal-backdrop\b[^"]*"[^>]*>`).FindAllString(page, -1)
	if len(dialogs) < 100 {
		t.Fatalf("only %d dialogs found", len(dialogs))
	}
	for _, d := range dialogs {
		if !strings.Contains(d, ` id="`) || !regexp.MustCompile(`class="[^"]*\bhidden\b`).MatchString(d) {
			t.Errorf("dialog without an id, or not hidden at start, is not reset: %.120s", d)
		}
	}
}
