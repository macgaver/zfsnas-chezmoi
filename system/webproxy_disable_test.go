package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zfsnas/internal/webproxy"
)

// fakeProxyIncus answers for one container; owner is its system mark.
func fakeProxyIncus(t *testing.T, owner string) *[]string {
	t.Helper()
	old := webProxyIncus
	t.Cleanup(func() { webProxyIncus = old })
	cmds := &[]string{}
	exists := true
	webProxyIncus = func(args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		*cmds = append(*cmds, cmd)
		switch {
		case strings.HasPrefix(cmd, "query /1.0/instances/"+WebProxyInstance):
			if !exists {
				return nil, errors.New("not found")
			}
			return []byte(`{"name":"` + WebProxyInstance + `","status":"Stopped","config":{"user.zfsnas.system":"` + owner + `"}}`), nil
		case strings.HasPrefix(cmd, "delete "):
			exists = false
		}
		return nil, nil
	}
	return cmds
}

func countCmd(cmds []string, prefix string) (n int) {
	for _, c := range cmds {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return
}

// Disabling the Web Proxy deletes its container (it holds nothing to keep)
// and the network ACL made for it.
func TestWebProxyDisabledDeletesContainer(t *testing.T) {
	dir := t.TempDir()
	if err := webproxy.Save(dir, &webproxy.Config{}); err != nil {
		t.Fatal(err)
	}
	cmds := fakeProxyIncus(t, webProxySystemVal)
	if _, err := WebProxySync(context.Background(), dir, nil); err != nil {
		t.Fatal(err)
	}
	if countCmd(*cmds, "delete --force "+WebProxyInstance) != 1 || countCmd(*cmds, "network acl delete "+webProxyACLName) != 1 {
		t.Fatalf("not deleted: %q", *cmds)
	}
}

// Somebody else's instance of that name is never touched.
func TestWebProxyDisabledKeepsForeignInstance(t *testing.T) {
	dir := t.TempDir()
	if err := webproxy.Save(dir, &webproxy.Config{}); err != nil {
		t.Fatal(err)
	}
	cmds := fakeProxyIncus(t, "")
	if _, err := WebProxySync(context.Background(), dir, nil); err != nil {
		t.Fatal(err)
	}
	if countCmd(*cmds, "delete") != 0 || countCmd(*cmds, "stop") != 0 || countCmd(*cmds, "network acl delete") != 0 {
		t.Fatalf("touched a foreign instance: %q", *cmds)
	}
}

// A container left by a version that only stopped it is removed; a missing or
// unreadable configuration is not proof that the feature was disabled.
func TestWebProxyRemoveLeftover(t *testing.T) {
	dir := t.TempDir()
	cmds := fakeProxyIncus(t, webProxySystemVal)
	webProxyRemoveLeftover(dir)
	if countCmd(*cmds, "delete") != 0 {
		t.Fatal("deleted without a saved configuration")
	}
	p := webproxy.Path(dir)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("{broken"), 0600); err != nil {
		t.Fatal(err)
	}
	webProxyRemoveLeftover(dir)
	if countCmd(*cmds, "delete") != 0 {
		t.Fatal("deleted with an unreadable configuration")
	}
	if err := webproxy.Save(dir, &webproxy.Config{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	webProxyRemoveLeftover(dir)
	if countCmd(*cmds, "delete") != 0 {
		t.Fatal("deleted while enabled")
	}
	if err := webproxy.Save(dir, &webproxy.Config{}); err != nil {
		t.Fatal(err)
	}
	webProxyRemoveLeftover(dir)
	webProxyRemoveLeftover(dir)
	if countCmd(*cmds, "delete --force "+WebProxyInstance) != 1 {
		t.Fatalf("leftover not removed once: %q", *cmds)
	}
}
