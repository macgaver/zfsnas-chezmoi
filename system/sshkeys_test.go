package system

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// sshTestHome points the identity at a temp home and restores the stubs.
func sshTestHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	oldHome, oldScan, oldPass, oldKey, oldLook, oldDial := sshHomeDir, sshKeyscanRun, sshpassRun, sshKeyRun, sshpassLookPath, sshDial
	sshHomeDir = func() (string, error) { return home, nil }
	t.Cleanup(func() {
		sshHomeDir, sshKeyscanRun, sshpassRun, sshKeyRun, sshpassLookPath, sshDial = oldHome, oldScan, oldPass, oldKey, oldLook, oldDial
	})
	return home
}

func needKeygen(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
}

// A throwaway host key, as ssh-keyscan would print it.
func fakeHostKey(t *testing.T, dir, name string) (typ, blob string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", p).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v %s", err, out)
	}
	b, _ := os.ReadFile(p + ".pub")
	f := strings.Fields(string(b))
	return f[0], f[1]
}

func TestSSHIdentityCreatedOnceAndFingerprintMatchesOpenSSH(t *testing.T) {
	needKeygen(t)
	home := sshTestHome(t)
	id, err := GetSSHIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if id.KeyPath != filepath.Join(home, ".ssh", "id_ed25519") || !strings.HasPrefix(id.PublicKey, "ssh-ed25519 ") {
		t.Fatalf("unexpected identity %+v", id)
	}
	out, err := exec.Command("ssh-keygen", "-lf", id.KeyPath+".pub").Output()
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Fields(string(out))[1]; id.Fingerprint != want {
		t.Fatalf("fingerprint %s, ssh-keygen says %s", id.Fingerprint, want)
	}
	again, _ := GetSSHIdentity()
	if again.PublicKey != id.PublicKey {
		t.Fatal("a second call must not replace the key")
	}
	if st, _ := os.Stat(id.KeyPath); st.Mode().Perm() != 0600 {
		t.Fatalf("private key mode %v", st.Mode().Perm())
	}
}

func TestRegenerateKeepsOldKey(t *testing.T) {
	needKeygen(t)
	sshTestHome(t)
	old, _ := GetSSHIdentity()
	id, backup, err := RegenerateSSHIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if id.PublicKey == old.PublicKey {
		t.Fatal("key was not replaced")
	}
	b, err := os.ReadFile(backup + ".pub")
	if err != nil || strings.TrimSpace(string(b)) != old.PublicKey {
		t.Fatalf("old key not kept at %s: %v", backup, err)
	}
}

func TestTargetNormalizeRejectsOptionInjection(t *testing.T) {
	bad := []SSHTarget{
		{Host: "-oProxyCommand=touch /tmp/x"},
		{Host: "a b"},
		{Host: "host;id"},
		{Host: ""},
		{Host: "nas", User: "-l"},
		{Host: "nas", User: "root;id"},
		{Host: "nas", Port: 70000},
	}
	for _, b := range bad {
		if err := b.Normalize(); err == nil {
			t.Errorf("%+v accepted", b)
		}
	}
	ok := SSHTarget{Host: " backup.example.com ", User: ""}
	if err := ok.Normalize(); err != nil || ok.User != "root" || ok.Port != 22 || ok.Host != "backup.example.com" {
		t.Fatalf("normalize: %+v %v", ok, err)
	}
	for ds, want := range map[string]bool{"tank/backup": true, "tank": true, "-o x": false, "tank//a": false, "tank/a b": false, "tank;rm": false} {
		if ValidRemoteDataset(ds) != want {
			t.Errorf("ValidRemoteDataset(%q) != %v", ds, want)
		}
	}
}

func TestKnownHostMatchesHashedEntries(t *testing.T) {
	needKeygen(t)
	dir := t.TempDir()
	typ, blob := fakeHostKey(t, dir, "hk")
	kh := filepath.Join(dir, "known_hosts")
	os.WriteFile(kh, []byte("[backup.example.com]:2222 "+typ+" "+blob+"\n"), 0600)
	if out, err := exec.Command("ssh-keygen", "-H", "-f", kh).CombinedOutput(); err != nil {
		t.Fatalf("hash: %v %s", err, out)
	}
	b, _ := os.ReadFile(kh)
	field := strings.Fields(string(b))[0]
	if !strings.HasPrefix(field, "|1|") {
		t.Fatalf("not hashed: %s", b)
	}
	if !knownHostMatches(field, "[backup.example.com]:2222") {
		t.Fatal("hashed entry not recognised")
	}
	if knownHostMatches(field, "backup.example.com") {
		t.Fatal("port must be part of the name")
	}
	if !knownHostMatches("nas,10.0.0.5", "10.0.0.5") {
		t.Fatal("plain comma list")
	}
}

func TestHostKeyStatus(t *testing.T) {
	scanned := []SSHHostKey{{Type: "ssh-ed25519", blob: "AAA"}, {Type: "ssh-rsa", blob: "BBB"}}
	cases := []struct {
		pinned []pinnedKey
		want   string
	}{
		{nil, HostKeyNew},
		{[]pinnedKey{{"ssh-ed25519", "AAA"}}, HostKeyMatch},
		{[]pinnedKey{{"ssh-ed25519", "ZZZ"}}, HostKeyMismatch},
		{[]pinnedKey{{"ssh-ed25519", "AAA"}, {"ssh-rsa", "YYY"}}, HostKeyMismatch},
		{[]pinnedKey{{"ecdsa-sha2-nistp256", "CCC"}}, HostKeyMismatch},
	}
	for i, c := range cases {
		if got := hostKeyStatus(scanned, c.pinned); got != c.want {
			t.Errorf("case %d: %s, want %s", i, got, c.want)
		}
	}
}

func TestPinHostKeysAddsAndReplaces(t *testing.T) {
	home := sshTestHome(t)
	kh := filepath.Join(home, ".ssh", "known_hosts")
	os.MkdirAll(filepath.Dir(kh), 0700)
	os.WriteFile(kh, []byte("other ssh-ed25519 OTHER\nnas ssh-ed25519 OLD\n"), 0600)
	tg := SSHTarget{Host: "nas", Port: 22}
	keys := []SSHHostKey{{Type: "ssh-ed25519", blob: "NEW"}}

	if err := pinSSHHostKeys(tg, keys, false); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(kh)
	if !strings.Contains(string(b), "nas ssh-ed25519 OLD") || !strings.Contains(string(b), "nas ssh-ed25519 NEW") {
		t.Fatalf("add without replace: %s", b)
	}
	if err := pinSSHHostKeys(tg, keys, true); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(kh)
	if strings.Contains(string(b), "OLD") || !strings.Contains(string(b), "other ssh-ed25519 OTHER") || strings.Count(string(b), "NEW") != 1 {
		t.Fatalf("replace: %s", b)
	}
	pinSSHHostKeys(tg, keys, false)
	b, _ = os.ReadFile(kh)
	if strings.Count(string(b), "NEW") != 1 {
		t.Fatalf("pinning twice duplicated the key: %s", b)
	}
	if st, _ := os.Stat(kh); st.Mode().Perm() != 0600 {
		t.Fatalf("known_hosts mode %v", st.Mode().Perm())
	}
}

// The remote script really adds the key once and fixes a missing newline.
func TestAuthorizeScriptIdempotent(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".ssh"), 0755)
	ak := filepath.Join(home, ".ssh", "authorized_keys")
	os.WriteFile(ak, []byte("ssh-ed25519 AAAAexisting user@laptop"), 0644) // no final newline
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI it's-quoted znas@nas"
	run := func() string {
		cmd := exec.Command("sh", "-c", sshAuthorizeScript(key))
		cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v %s", err, out)
		}
		return string(out)
	}
	if out := run(); !strings.Contains(out, "ZNAS_KEY_ADDED") {
		t.Fatalf("first run: %s", out)
	}
	if out := run(); !strings.Contains(out, "ZNAS_KEY_PRESENT") {
		t.Fatalf("second run: %s", out)
	}
	b, _ := os.ReadFile(ak)
	want := "ssh-ed25519 AAAAexisting user@laptop\n" + key + "\n"
	if string(b) != want {
		t.Fatalf("authorized_keys:\n%q\nwant\n%q", b, want)
	}
	if st, _ := os.Stat(ak); st.Mode().Perm() != 0600 {
		t.Fatalf("authorized_keys mode %v", st.Mode().Perm())
	}
	if st, _ := os.Stat(filepath.Dir(ak)); st.Mode().Perm() != 0700 {
		t.Fatalf(".ssh mode %v", st.Mode().Perm())
	}
}

func TestClassifyAuthorizeFailure(t *testing.T) {
	if classifyAuthorizeFailure("user@nas: Permission denied (publickey).", 255) != ErrPasswordLoginOff {
		t.Error("publickey only")
	}
	if classifyAuthorizeFailure("", 5) != ErrWrongPassword {
		t.Error("sshpass 5")
	}
	if classifyAuthorizeFailure("Permission denied (publickey,password).", 255) != ErrWrongPassword {
		t.Error("password refused")
	}
	if classifyAuthorizeFailure("Host key verification failed.", 255) != ErrHostKeyNotConfirmed {
		t.Error("host key")
	}
}

func TestRemoteZFSCmd(t *testing.T) {
	if remoteZFSCmd("root@nas") != "zfs" || remoteZFSCmd("backup@nas") != "sudo zfs" || remoteZFSCmd("rootless@nas") != "sudo zfs" {
		t.Fatal("remoteZFSCmd")
	}
}

// stubScan makes ssh-keyscan answer with one ed25519 key.
func stubScan(typ, blob string) {
	sshKeyscanRun = func(host string, port int) ([]byte, error) {
		return []byte("# " + host + " SSH-2.0\n" + knownHostsName(host, port) + " " + typ + " " + blob + "\n"), nil
	}
}

func TestAuthorizeFlow(t *testing.T) {
	needKeygen(t)
	home := sshTestHome(t)
	typ, blob := fakeHostKey(t, t.TempDir(), "hk")
	stubScan(typ, blob)
	fp, _ := SSHKeyFingerprint(blob)
	sshpassLookPath = func() bool { return true }
	tg := SSHTarget{Host: "backup.example.com", Port: 2222, User: "backup"}

	var passArgs []string
	sshpassRun = func(pw string, args []string) (string, int, error) {
		passArgs = args
		if pw != "s3cret pass" {
			return "Permission denied, please try again.", 5, nil
		}
		return "ZNAS_KEY_ADDED\n", 0, nil
	}
	verifyOK := false
	sshKeyRun = func(args []string) (string, error) {
		if verifyOK {
			return "", nil
		}
		return "Permission denied (publickey).", &exec.ExitError{}
	}
	kh := filepath.Join(home, ".ssh", "known_hosts")

	// Unconfirmed fingerprints never reach the password step.
	if _, err := AuthorizeSSHKey(tg, "s3cret pass", []string{"SHA256:other"}, false); err != ErrHostKeyNotConfirmed {
		t.Fatalf("want not-confirmed, got %v", err)
	}
	if passArgs != nil {
		t.Fatal("password sent before host key confirmation")
	}
	if _, err := AuthorizeSSHKey(tg, "wrong", []string{fp}, false); err != ErrWrongPassword {
		t.Fatalf("want wrong password, got %v", err)
	}
	for _, a := range passArgs {
		if strings.Contains(a, "wrong") {
			t.Fatal("password on the ssh command line")
		}
	}
	// Key login fails after the copy: nothing pinned.
	if _, err := AuthorizeSSHKey(tg, "s3cret pass", []string{fp}, false); err == nil {
		t.Fatal("verify failure must fail")
	}
	if b, _ := os.ReadFile(kh); len(b) != 0 {
		t.Fatalf("host pinned although the key login failed: %s", b)
	}
	verifyOK = true
	res, err := AuthorizeSSHKey(tg, "s3cret pass", []string{fp}, false)
	if err != nil || !res.Added || res.HostKeyStatus != HostKeyNew {
		t.Fatalf("authorize: %+v %v", res, err)
	}
	b, _ := os.ReadFile(kh)
	if string(b) != "[backup.example.com]:2222 "+typ+" "+blob+"\n" {
		t.Fatalf("pinned: %q", b)
	}
	joined := strings.Join(passArgs, " ")
	for _, want := range []string{"StrictHostKeyChecking=yes", "PubkeyAuthentication=no", "-p 2222", "backup@backup.example.com"} {
		if !strings.Contains(joined, want) {
			t.Errorf("ssh args miss %q: %s", want, joined)
		}
	}

	// The server's key changes: refused unless replace is asked.
	typ2, blob2 := fakeHostKey(t, t.TempDir(), "hk2")
	stubScan(typ2, blob2)
	fp2, _ := SSHKeyFingerprint(blob2)
	if _, err := AuthorizeSSHKey(tg, "s3cret pass", []string{fp2}, false); err != ErrHostKeyChanged {
		t.Fatalf("want host key changed, got %v", err)
	}
	if res, err := AuthorizeSSHKey(tg, "s3cret pass", []string{fp2}, true); err != nil || res.HostKeyStatus != HostKeyMismatch {
		t.Fatalf("replace: %+v %v", res, err)
	}
	b, _ = os.ReadFile(kh)
	if strings.Contains(string(b), blob) || !strings.Contains(string(b), blob2) {
		t.Fatalf("old host key not replaced: %s", b)
	}
}

func TestTargetChecklist(t *testing.T) {
	needKeygen(t)
	home := sshTestHome(t)
	typ, blob := fakeHostKey(t, t.TempDir(), "hk")
	stubScan(typ, blob)
	tg := SSHTarget{Host: "backup.example.com", User: "backup"}
	status := func(cs []SSHCheck) string {
		var s []string
		for _, c := range cs {
			s = append(s, c.ID+"="+c.Status)
		}
		return strings.Join(s, " ")
	}

	sshDial = func(string) error { return os.ErrDeadlineExceeded }
	cs, _ := TestSSHTarget(tg, "tank/backup")
	if got := status(cs); got != "reach=fail hostkey=skip login=skip zfs=skip dataset=skip" {
		t.Fatalf("unreachable: %s", got)
	}

	sshDial = func(string) error { return nil }
	cs, _ = TestSSHTarget(tg, "tank/backup")
	if got := status(cs); got != "reach=ok hostkey=fail login=skip zfs=skip dataset=skip" {
		t.Fatalf("not pinned: %s", got)
	}

	os.MkdirAll(filepath.Join(home, ".ssh"), 0700)
	os.WriteFile(filepath.Join(home, ".ssh", "known_hosts"), []byte("backup.example.com "+typ+" "+blob+"\n"), 0600)
	remote := map[string]string{} // command → output ("ERR:" prefix fails)
	sshKeyRun = func(args []string) (string, error) {
		out, ok := remote[args[len(args)-1]]
		if !ok || strings.HasPrefix(out, "ERR:") {
			return strings.TrimPrefix(out, "ERR:"), &exec.ExitError{}
		}
		return out, nil
	}
	remote["echo ZNAS_OK"] = "ZNAS_OK\n"
	remote["sudo zfs list -H -o name -d 0"] = "ERR:sudo: a password is required\n"
	cs, _ = TestSSHTarget(tg, "tank/backup")
	if got := status(cs); got != "reach=ok hostkey=ok login=ok zfs=fail dataset=skip" || !strings.Contains(cs[3].Fix, "NOPASSWD") {
		t.Fatalf("sudo needs password: %s / %s", got, cs[3].Fix)
	}

	remote["sudo zfs list -H -o name -d 0"] = "tank\n"
	remote["sudo zfs list -H -o name 'tank'"] = "tank\n"
	cs, _ = TestSSHTarget(tg, "tank/backup")
	if got := status(cs); got != "reach=ok hostkey=ok login=ok zfs=ok dataset=ok" || !strings.Contains(cs[4].Detail, "will be created") {
		t.Fatalf("parent exists: %s %s", got, cs[4].Detail)
	}
	cs, _ = TestSSHTarget(tg, "tank/a/b")
	if cs[4].Status != "fail" {
		t.Fatalf("missing parent: %+v", cs[4])
	}
	cs, _ = TestSSHTarget(tg, "")
	if cs[4].Status != "skip" {
		t.Fatalf("no dataset: %+v", cs[4])
	}
	if _, err := TestSSHTarget(tg, "tank;reboot"); err == nil {
		t.Fatal("bad dataset accepted")
	}
}

func TestRestoreSSHIdentity(t *testing.T) {
	needKeygen(t)
	home := sshTestHome(t)
	src := t.TempDir()
	fakeHostKey(t, src, "id_ed25519")
	priv, _ := os.ReadFile(filepath.Join(src, "id_ed25519"))
	pub, _ := os.ReadFile(filepath.Join(src, "id_ed25519.pub"))
	files := map[string][]byte{"id_ed25519": priv, "id_ed25519.pub": pub, "known_hosts": []byte("nas ssh-ed25519 AAA\n")}
	key := filepath.Join(home, ".ssh", "id_ed25519")

	// No local key: restored.
	if msg, err := RestoreSSHIdentity(files, false); err != nil || !strings.Contains(msg, "restored") {
		t.Fatalf("%s %v", msg, err)
	}
	if b, _ := os.ReadFile(key + ".pub"); string(b) != string(pub) {
		t.Fatal("public key not restored")
	}
	if st, _ := os.Stat(key); st.Mode().Perm() != 0600 {
		t.Fatalf("private key mode %v", st.Mode().Perm())
	}
	// A different local key in use: kept.
	RegenerateSSHIdentity()
	local, _ := os.ReadFile(key + ".pub")
	if msg, _ := RestoreSSHIdentity(files, false); !strings.Contains(msg, "kept") {
		t.Fatalf("local key replaced: %s", msg)
	}
	if b, _ := os.ReadFile(key + ".pub"); string(b) != string(local) {
		t.Fatal("local key changed")
	}
	// replaceKey: restored, local one kept as .bak.
	if msg, _ := RestoreSSHIdentity(files, true); !strings.Contains(msg, "restored") {
		t.Fatalf("replace: %s", msg)
	}
	baks, _ := filepath.Glob(key + ".bak-*.pub")
	if len(baks) == 0 {
		t.Fatal("local key not kept as .bak")
	}
	kh, _ := os.ReadFile(filepath.Join(home, ".ssh", "known_hosts"))
	if strings.Count(string(kh), "nas ssh-ed25519 AAA") != 1 {
		t.Fatalf("known_hosts merge: %q", kh)
	}
	// Export returns the same files.
	got := SSHIdentityFiles()
	if string(got["id_ed25519.pub"]) != string(pub) || got["known_hosts"] == nil {
		t.Fatal("SSHIdentityFiles")
	}
}
