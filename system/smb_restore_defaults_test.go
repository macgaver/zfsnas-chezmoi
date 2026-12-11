package system

import (
	"reflect"
	"strings"
	"testing"
)

// Shaped like the Debian/Ubuntu package template: [homes] commented out,
// comment blocks between sections that describe the NEXT section.
const smbTmplSample = `[global]
   workgroup = WORKGROUP

#======================= Share Definitions =======================

# Un-comment the following to share home directories
;[homes]
;   comment = Home Directories
;   browseable = no

[printers]
   comment = All Printers
   browseable = no
   path = /var/tmp
   printable = yes

# Windows clients look for this share name as a source of downloadable
# printer drivers
[print$]
   comment = Printer Drivers
   path = /var/lib/samba/printers
   browseable = yes
   read only = yes
# Uncomment to allow remote administration of Windows print drivers.
;   write list = root, @lpadmin
`

const smbConfCleaned = `; [global]
;    workgroup = WORKGROUP

;[homes]
;   comment = Home Directories

` + smbGlobalBeginMarker + `
[global]
   workgroup = WORKGROUP
` + smbGlobalEndMarker + `
` + smbBeginMarker + `
[media]
   path = /mnt/tank/media
` + smbEndMarker

func TestRestoreSmbSectionsPutsPrintersBackBeforeZNASBlocks(t *testing.T) {
	out, restored := restoreSmbSections(smbConfCleaned, smbTmplSample, smbDistroDefaultSections)

	// [homes] is commented out in the template: nothing to restore for it.
	if want := []string{"printers", "print$"}; !reflect.DeepEqual(restored, want) {
		t.Fatalf("restored = %v, want %v", restored, want)
	}
	pr := strings.Index(out, "[printers]")
	pd := strings.Index(out, "[print$]")
	gb := strings.Index(out, smbGlobalBeginMarker)
	if pr < 0 || pd < 0 || !(pr < pd && pd < gb) {
		t.Fatalf("sections not placed before the ZNAS blocks:\n%s", out)
	}
	if !strings.Contains(out, "   path = /var/lib/samba/printers\n   browseable = yes\n   read only = yes\n") {
		t.Fatalf("[print$] body not copied whole:\n%s", out)
	}
	// The trailing comment of [print$] in the template is not copied, and the
	// comment that introduces [print$] does not end up inside [printers].
	if strings.Contains(out, "Uncomment to allow remote administration") ||
		strings.Contains(out[pr:pd], "Windows clients look") {
		t.Fatalf("comments of the next section were copied:\n%s", out)
	}
	// ZNAS blocks untouched.
	if !strings.Contains(out, smbBeginMarker+"\n[media]\n   path = /mnt/tank/media\n"+smbEndMarker) {
		t.Fatalf("managed shares block changed:\n%s", out)
	}
}

func TestRestoreSmbSectionsIsIdempotent(t *testing.T) {
	once, _ := restoreSmbSections(smbConfCleaned, smbTmplSample, smbDistroDefaultSections)
	twice, restored := restoreSmbSections(once, smbTmplSample, smbDistroDefaultSections)
	if len(restored) != 0 || twice != once {
		t.Fatalf("second restore changed smb.conf (restored %v)", restored)
	}
}

// On a distro whose template has an ACTIVE [homes], it comes back, unless
// ZNAS manages home folders (the caller then leaves it out of the list).
func TestRestoreSmbSectionsActiveHomes(t *testing.T) {
	tmpl := strings.Replace(smbTmplSample, ";[homes]\n;   comment = Home Directories\n;   browseable = no",
		"[homes]\n   comment = Home Directories\n   browseable = no", 1)
	_, restored := restoreSmbSections(smbConfCleaned, tmpl, smbDistroDefaultSections)
	if want := []string{"printers", "print$", "homes"}; !reflect.DeepEqual(restored, want) {
		t.Fatalf("restored = %v, want %v", restored, want)
	}
	_, restored = restoreSmbSections(smbConfCleaned, tmpl, []string{"printers", "print$"})
	if want := []string{"printers", "print$"}; !reflect.DeepEqual(restored, want) {
		t.Fatalf("with homes skipped: restored = %v, want %v", restored, want)
	}
}

func TestRestoreSmbSectionsNoZNASBlockAppends(t *testing.T) {
	out, restored := restoreSmbSections("[global]\n   workgroup = X\n", smbTmplSample, []string{"printers"})
	if len(restored) != 1 || !strings.HasSuffix(strings.TrimSpace(out), "printable = yes") {
		t.Fatalf("restored %v, out:\n%s", restored, out)
	}
}
