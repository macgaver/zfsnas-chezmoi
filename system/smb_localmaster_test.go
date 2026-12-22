package system

import (
	"strings"
	"testing"
)

// ZNAS stays out of the NetBIOS master-browser election unless asked: two
// NAS boxes both claiming WORKGROUP<1d> flood nmbd's log.
func TestSmbGlobalLines_LocalMaster(t *testing.T) {
	def := smbGlobalLines(100, "WORKGROUP", "", false, false)
	if !strings.Contains(def, "   local master = no\n") {
		t.Fatalf("default must not be master:\n%s", def)
	}
	on := smbGlobalLines(100, "WORKGROUP", "", false, true)
	if !strings.Contains(on, "   local master = yes\n") || strings.Contains(on, "local master = no") {
		t.Fatalf("switch on must allow the election:\n%s", on)
	}
}

// A hand-written "local master" line in the custom settings wins and is not
// doubled by ours (Samba would take the last one; two lines confuse readers).
func TestSmbGlobalLines_CustomLocalMasterWins(t *testing.T) {
	got := smbGlobalLines(100, "WORKGROUP", "server string = My NAS\nLocal  Master=yes", false, false)
	n := 0
	for _, l := range strings.Split(got, "\n") {
		if smbLocalMasterRe.MatchString(l) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("expected only the custom line:\n%s", got)
	}
	if !strings.Contains(got, "   Local  Master=yes\n") || !strings.Contains(got, "   server string = My NAS\n") {
		t.Fatalf("custom lines must be kept verbatim:\n%s", got)
	}
}

func TestSmbGlobalBlockLacksLocalMaster(t *testing.T) {
	old := "x\n" + smbGlobalBeginMarker + "\n[global]\n   workgroup = WORKGROUP\n" + smbGlobalEndMarker + "\n"
	if !smbGlobalBlockLacksLocalMaster(old) {
		t.Fatal("a block written by an older version needs the line")
	}
	cur := "x\n" + smbGlobalBeginMarker + "\n[global]\n   local master = no\n" + smbGlobalEndMarker + "\n"
	if smbGlobalBlockLacksLocalMaster(cur) {
		t.Fatal("a block with the line is up to date")
	}
	if smbGlobalBlockLacksLocalMaster("[global]\n   workgroup = X\n") {
		t.Fatal("no managed block (Samba not set up by ZNAS): nothing to do")
	}
}

// The upgrade adds one line and leaves the rest alone, [homes] included.
func TestInsertSmbLocalMaster(t *testing.T) {
	old := "; [global]\nx\n" + smbGlobalBeginMarker + "\n[global]\n   workgroup = LAB\n\n[homes]\n   path = /tank/home/%U\n" + smbGlobalEndMarker + "\n[data]\n"
	got := insertSmbLocalMaster(old, false)
	if strings.Replace(got, "   local master = no\n", "", 1) != old || smbGlobalBlockLacksLocalMaster(got) {
		t.Fatalf("got:\n%s", got)
	}
	if again := insertSmbLocalMaster(got, true); again != got {
		t.Fatalf("a second run must change nothing:\n%s", again)
	}
	if s := "[global]\n   workgroup = X\n"; insertSmbLocalMaster(s, false) != s {
		t.Fatal("no managed block: nothing to do")
	}
}
