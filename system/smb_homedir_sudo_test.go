package system

import (
	"os"
	"regexp"
	"testing"
)

// The portal runs as an unprivileged service user. A file command on a
// dataset run without sudo fails with "Permission denied": the SMB home
// folder was never created and the [homes] share pointed at nothing.
func TestSMBFileCommandsGoThroughSudo(t *testing.T) {
	src, err := os.ReadFile("smb.go")
	if err != nil {
		t.Fatal(err)
	}
	bare := regexp.MustCompile(`exec\.Command\("(mkdir|chmod|chown|rmdir|rm|mv|cp)"`)
	if m := bare.FindAll(src, -1); len(m) > 0 {
		t.Fatalf("smb.go runs file commands without sudo: %q", m)
	}
}
