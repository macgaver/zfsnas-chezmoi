// system/sshkeys.go
// The server's own SSH identity: the key pair of the portal's process user
// (the service account on a host, root on the appliance, where /root/.ssh is
// a persisted directory). It is what replication, InterLink and sshfs mounts
// log in with. This file shows it, pins remote host keys, copies the public
// key to a remote server with a one-time password (an ssh-copy-id that never
// trusts an unconfirmed host key) and tests a replication target.
package system

import (
	"zfsnas/internal/durable"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// sshHomeDir is the process user's home; a variable so tests use a temp dir.
var sshHomeDir = func() (string, error) {
	u, err := user.Current()
	if err != nil {
		return "", fmt.Errorf("cannot determine current user: %w", err)
	}
	return u.HomeDir, nil
}

// sshIdentityPaths returns ~/.ssh, the private key and known_hosts.
func sshIdentityPaths() (dir, key, known string, err error) {
	home, err := sshHomeDir()
	if err != nil {
		return "", "", "", err
	}
	dir = filepath.Join(home, ".ssh")
	return dir, filepath.Join(dir, "id_ed25519"), filepath.Join(dir, "known_hosts"), nil
}

// SSHIdentity describes the server's own key pair.
type SSHIdentity struct {
	PublicKey   string    `json:"public_key"`
	Fingerprint string    `json:"fingerprint"`
	User        string    `json:"user"`
	Host        string    `json:"host"`
	KeyPath     string    `json:"key_path"`
	Created     time.Time `json:"created"`
}

// sshKeygenRun runs ssh-keygen; replaced in tests.
var sshKeygenRun = func(args ...string) ([]byte, error) {
	return exec.Command("ssh-keygen", args...).CombinedOutput()
}

func sshGenerateKey(keyPath string) error {
	if err := os.MkdirAll(filepath.Dir(keyPath), 0700); err != nil {
		return fmt.Errorf("cannot create %s: %w", filepath.Dir(keyPath), err)
	}
	comment := "znas@" + GetHostname()
	out, err := sshKeygenRun("-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", keyPath)
	if err != nil {
		return fmt.Errorf("ssh-keygen failed: %v — %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// GetSSHIdentity returns the server's key pair, creating it when missing.
func GetSSHIdentity() (*SSHIdentity, error) {
	_, keyPath, _, err := sshIdentityPaths()
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(keyPath); os.IsNotExist(err) {
		if err := sshGenerateKey(keyPath); err != nil {
			return nil, err
		}
	}
	return readSSHIdentity(keyPath)
}

func readSSHIdentity(keyPath string) (*SSHIdentity, error) {
	pub, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		return nil, fmt.Errorf("cannot read public key: %w", err)
	}
	line := strings.TrimSpace(string(pub))
	f := strings.Fields(line)
	if len(f) < 2 {
		return nil, fmt.Errorf("public key %s.pub is not valid", keyPath)
	}
	fp, err := SSHKeyFingerprint(f[1])
	if err != nil {
		return nil, err
	}
	id := &SSHIdentity{PublicKey: line, Fingerprint: fp, User: GetProcessUser(), Host: GetHostname(), KeyPath: keyPath}
	if st, err := os.Stat(keyPath); err == nil {
		id.Created = st.ModTime()
	}
	return id, nil
}

// RegenerateSSHIdentity replaces the key pair. The old one is kept as
// id_ed25519.bak-<time> (and .pub), never deleted.
func RegenerateSSHIdentity() (*SSHIdentity, string, error) {
	_, keyPath, _, err := sshIdentityPaths()
	if err != nil {
		return nil, "", err
	}
	backup := ""
	if _, err := os.Stat(keyPath); err == nil {
		backup = keyPath + ".bak-" + time.Now().Format("20060102-150405")
		if err := os.Rename(keyPath, backup); err != nil {
			return nil, "", fmt.Errorf("cannot keep the old key: %w", err)
		}
		os.Rename(keyPath+".pub", backup+".pub") //nolint:errcheck
	}
	if err := sshGenerateKey(keyPath); err != nil {
		if backup != "" { // put the old key back rather than leave none
			os.Rename(backup, keyPath)              //nolint:errcheck
			os.Rename(backup+".pub", keyPath+".pub") //nolint:errcheck
		}
		return nil, "", err
	}
	id, err := readSSHIdentity(keyPath)
	return id, backup, err
}

// SSHKeyFingerprint is OpenSSH's SHA256 fingerprint of a base64 key blob.
func SSHKeyFingerprint(blobB64 string) (string, error) {
	blob, err := base64.StdEncoding.DecodeString(blobB64)
	if err != nil {
		return "", fmt.Errorf("key is not valid base64")
	}
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), nil
}

// ── Target validation ───────────────────────────────────────────────────────

// SSHTarget is a remote server reached over SSH.
type SSHTarget struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	User string `json:"user"`
}

var (
	sshHostRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.\-]{0,252}$`)
	sshUserRe    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,31}$`)
	sshDatasetRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/\-]*$`)
)

// Normalize fills defaults and rejects anything that could become an ssh
// option or break out of an argument.
func (t *SSHTarget) Normalize() error {
	t.Host = strings.TrimSpace(t.Host)
	t.User = strings.TrimSpace(t.User)
	if t.User == "" {
		t.User = "root"
	}
	if t.Port == 0 {
		t.Port = 22
	}
	if !sshHostRe.MatchString(t.Host) {
		return fmt.Errorf("%q is not a valid host name or IPv4 address", t.Host)
	}
	if t.Port < 1 || t.Port > 65535 {
		return fmt.Errorf("port must be between 1 and 65535")
	}
	if !sshUserRe.MatchString(t.User) {
		return fmt.Errorf("%q is not a valid user name", t.User)
	}
	return nil
}

// ValidRemoteDataset reports whether ds is a plausible ZFS dataset path.
func ValidRemoteDataset(ds string) bool {
	return sshDatasetRe.MatchString(ds) && !strings.Contains(ds, "//") && !strings.HasSuffix(ds, "/")
}

func (t SSHTarget) dest() string { return t.User + "@" + t.Host }

// knownHostsName is how OpenSSH names a host in known_hosts.
func knownHostsName(host string, port int) string {
	if port == 22 || port == 0 {
		return host
	}
	return fmt.Sprintf("[%s]:%d", host, port)
}

// ── Host keys ───────────────────────────────────────────────────────────────

// SSHHostKey is one key a server presents.
type SSHHostKey struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	blob        string
}

// Host key status against the pinned known_hosts.
const (
	HostKeyNew      = "new"
	HostKeyMatch    = "match"
	HostKeyMismatch = "mismatch"
)

// sshKeyscanRun runs ssh-keyscan; replaced in tests.
var sshKeyscanRun = func(host string, port int) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "ssh-keyscan", "-T", "8", "-p", strconv.Itoa(port),
		"-t", "ed25519,ecdsa,rsa", "--", host).Output()
}

// ScanSSHHostKeys asks the server for its host keys.
func ScanSSHHostKeys(t SSHTarget) ([]SSHHostKey, error) {
	out, _ := sshKeyscanRun(t.Host, t.Port) // exits 1 on partial failure
	var keys []SSHHostKey
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || strings.HasPrefix(f[0], "#") || seen[f[2]] {
			continue
		}
		fp, err := SSHKeyFingerprint(f[2])
		if err != nil {
			continue
		}
		seen[f[2]] = true
		keys = append(keys, SSHHostKey{Type: f[1], Fingerprint: fp, blob: f[2]})
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no SSH server answered on %s port %d", t.Host, t.Port)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Type < keys[j].Type })
	return keys, nil
}

// knownHostMatches reports whether a known_hosts host field names `name`
// (plain comma list or OpenSSH's hashed |1|salt|hash form).
func knownHostMatches(field, name string) bool {
	if strings.HasPrefix(field, "|1|") {
		parts := strings.Split(field, "|")
		if len(parts) != 4 {
			return false
		}
		salt, err1 := base64.StdEncoding.DecodeString(parts[2])
		want, err2 := base64.StdEncoding.DecodeString(parts[3])
		if err1 != nil || err2 != nil {
			return false
		}
		m := hmac.New(sha1.New, salt)
		m.Write([]byte(name))
		return hmac.Equal(m.Sum(nil), want)
	}
	for _, h := range strings.Split(field, ",") {
		if strings.EqualFold(h, name) {
			return true
		}
	}
	return false
}

type pinnedKey struct{ typ, blob string }

func readPinnedKeys(known, name string) []pinnedKey {
	b, err := os.ReadFile(known)
	if err != nil {
		return nil
	}
	var out []pinnedKey
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || strings.HasPrefix(f[0], "#") || strings.HasPrefix(f[0], "@") {
			continue
		}
		if knownHostMatches(f[0], name) {
			out = append(out, pinnedKey{f[1], f[2]})
		}
	}
	return out
}

// hostKeyStatus compares what the server presents with what is pinned.
func hostKeyStatus(scanned []SSHHostKey, pinned []pinnedKey) string {
	if len(pinned) == 0 {
		return HostKeyNew
	}
	match := false
	for _, s := range scanned {
		for _, p := range pinned {
			if p.typ != s.Type {
				continue
			}
			if p.blob != s.blob {
				return HostKeyMismatch
			}
			match = true
		}
	}
	if !match {
		return HostKeyMismatch // only other key types pinned: ssh refuses too
	}
	return HostKeyMatch
}

// SSHHostKeyStatus returns the server's keys and their status.
func SSHHostKeyStatus(t SSHTarget) ([]SSHHostKey, string, error) {
	keys, err := ScanSSHHostKeys(t)
	if err != nil {
		return nil, "", err
	}
	_, _, known, err := sshIdentityPaths()
	if err != nil {
		return nil, "", err
	}
	return keys, hostKeyStatus(keys, readPinnedKeys(known, knownHostsName(t.Host, t.Port))), nil
}

func knownHostsLines(t SSHTarget, keys []SSHHostKey) string {
	var b strings.Builder
	name := knownHostsName(t.Host, t.Port)
	for _, k := range keys {
		fmt.Fprintf(&b, "%s %s %s\n", name, k.Type, k.blob)
	}
	return b.String()
}

// pinSSHHostKeys records the keys in known_hosts. With replace, every
// existing entry for that host (plain or hashed) is dropped first.
func pinSSHHostKeys(t SSHTarget, keys []SSHHostKey, replace bool) error {
	dir, _, known, err := sshIdentityPaths()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	name := knownHostsName(t.Host, t.Port)
	old, _ := os.ReadFile(known)
	var kept []string
	have := map[string]bool{}
	for _, line := range strings.Split(strings.TrimRight(string(old), "\n"), "\n") {
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 3 && !strings.HasPrefix(f[0], "#") && !strings.HasPrefix(f[0], "@") && knownHostMatches(f[0], name) {
			if replace {
				continue
			}
			have[f[1]+" "+f[2]] = true
		}
		kept = append(kept, line)
	}
	for _, k := range keys {
		if !have[k.Type+" "+k.blob] {
			kept = append(kept, fmt.Sprintf("%s %s %s", name, k.Type, k.blob))
		}
	}
	tmp := known + ".znas-tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(kept, "\n")+"\n"), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, known)
}

func sameFingerprints(keys []SSHHostKey, confirmed []string) bool {
	if len(keys) != len(confirmed) {
		return false
	}
	want := map[string]bool{}
	for _, c := range confirmed {
		want[strings.TrimSpace(c)] = true
	}
	for _, k := range keys {
		if !want[k.Fingerprint] {
			return false
		}
	}
	return true
}

// ── Authorize (ssh-copy-id) ─────────────────────────────────────────────────

// Errors the wizard reacts to.
var (
	ErrSshpassMissing      = errors.New("sshpass is not installed")
	ErrHostKeyChanged      = errors.New("the server's host key differs from the one pinned for it")
	ErrHostKeyNotConfirmed = errors.New("the server now presents different host keys than the ones you confirmed; scan again")
	ErrWrongPassword       = errors.New("the server refused the user name or password")
	ErrPasswordLoginOff    = errors.New("the server does not accept password logins")
)

// sshAuthorizeScript appends key to ~/.ssh/authorized_keys once, with the
// modes sshd insists on, after fixing a missing final newline.
func sshAuthorizeScript(pubKey string) string {
	script := "K=" + shellQuote(pubKey) + `; umask 077; d="$HOME/.ssh"; f="$d/authorized_keys"; ` +
		`mkdir -p "$d" && touch "$f" && chmod 700 "$d" && chmod 600 "$f" || exit 1; ` +
		`if [ -s "$f" ] && [ -n "$(tail -c 1 "$f")" ]; then echo >> "$f"; fi; ` +
		`if grep -qxF "$K" "$f"; then echo ZNAS_KEY_PRESENT; else printf '%s\n' "$K" >> "$f" && echo ZNAS_KEY_ADDED; fi`
	return "sh -c " + shellQuote(script)
}

// sshpassRun runs `sshpass -d 3 ssh …` with the password on fd 3, so it is
// never on argv, in the environment or on disk. Replaced in tests.
var sshpassRun = func(password string, sshArgs []string) (string, int, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return "", -1, err
	}
	defer r.Close()
	if _, err := w.WriteString(password + "\n"); err != nil {
		w.Close()
		return "", -1, err
	}
	w.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sshpass", append([]string{"-d", "3", "ssh"}, sshArgs...)...)
	cmd.ExtraFiles = []*os.File{r}
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		return string(out), -1, err
	}
	return string(out), code, nil
}

// sshKeyRun runs ssh with the server's key and no password; replaced in tests.
var sshKeyRun = func(args []string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ssh", args...).CombinedOutput()
	return string(out), err
}

var sshpassLookPath = func() bool { return SshpassAvailable() }

func sshBatchArgs(keyPath, knownFile string, t SSHTarget) []string {
	args := []string{"-i", keyPath, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"-o", "ConnectTimeout=8", "-o", "StrictHostKeyChecking=yes", "-o", "LogLevel=ERROR"}
	if knownFile != "" {
		args = append(args, "-o", "UserKnownHostsFile="+knownFile, "-o", "GlobalKnownHostsFile=/dev/null")
	}
	return append(args, "-p", strconv.Itoa(t.Port), "--", t.dest())
}

// AuthorizeResult reports what the wizard did.
type AuthorizeResult struct {
	Added         bool   `json:"added"` // false: the key was already there
	HostKeyStatus string `json:"host_key_status"`
}

// AuthorizeSSHKey copies the server's public key to t with a one-time
// password, after checking the host keys are the ones the admin confirmed.
// The host keys are pinned only once a key login has worked.
func AuthorizeSSHKey(t SSHTarget, password string, confirmed []string, replaceHostKey bool) (*AuthorizeResult, error) {
	if err := t.Normalize(); err != nil {
		return nil, err
	}
	if password == "" {
		return nil, fmt.Errorf("the password of %s is required", t.dest())
	}
	if !sshpassLookPath() {
		return nil, ErrSshpassMissing
	}
	id, err := GetSSHIdentity()
	if err != nil {
		return nil, err
	}
	keys, status, err := SSHHostKeyStatus(t)
	if err != nil {
		return nil, err
	}
	if !sameFingerprints(keys, confirmed) {
		return nil, ErrHostKeyNotConfirmed
	}
	if status == HostKeyMismatch && !replaceHostKey {
		return nil, ErrHostKeyChanged
	}

	tmpDir, err := os.MkdirTemp("", "znas-ssh-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)
	tmpKnown := filepath.Join(tmpDir, "known_hosts")
	if err := os.WriteFile(tmpKnown, []byte(knownHostsLines(t, keys)), 0600); err != nil {
		return nil, err
	}

	args := []string{"-o", "UserKnownHostsFile=" + tmpKnown, "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "StrictHostKeyChecking=yes", "-o", "PubkeyAuthentication=no",
		"-o", "PreferredAuthentications=password,keyboard-interactive",
		"-o", "NumberOfPasswordPrompts=1", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
		"-p", strconv.Itoa(t.Port), "--", t.dest(), sshAuthorizeScript(id.PublicKey)}
	out, code, err := sshpassRun(password, args)
	if err != nil {
		return nil, fmt.Errorf("could not run sshpass: %v", err)
	}
	if code != 0 || !strings.Contains(out, "ZNAS_KEY_") {
		return nil, classifyAuthorizeFailure(out, code)
	}

	if vout, verr := sshKeyRun(append(sshBatchArgs(id.KeyPath, tmpKnown, t), "true")); verr != nil {
		return nil, fmt.Errorf("the key was copied but logging in with it failed: %s", sshFirstLine(vout, verr))
	}
	if err := pinSSHHostKeys(t, keys, status == HostKeyMismatch); err != nil {
		return nil, fmt.Errorf("the key works but the host key could not be pinned: %w", err)
	}
	return &AuthorizeResult{Added: strings.Contains(out, "ZNAS_KEY_ADDED"), HostKeyStatus: status}, nil
}

// classifyAuthorizeFailure turns sshpass/ssh output into a useful error.
func classifyAuthorizeFailure(out string, code int) error {
	low := strings.ToLower(out)
	switch {
	case code == 5: // sshpass: the password prompt came back
		return ErrWrongPassword
	case strings.Contains(low, "permission denied (") && !strings.Contains(low, "password") && !strings.Contains(low, "keyboard-interactive"):
		return ErrPasswordLoginOff // the server only offered other methods
	case strings.Contains(low, "permission denied"):
		return ErrWrongPassword
	case code == 6 || strings.Contains(low, "host key verification failed"):
		return ErrHostKeyNotConfirmed
	}
	return fmt.Errorf("copying the key failed: %s", sshFirstLine(out, fmt.Errorf("exit status %d", code)))
}

func sshFirstLine(out string, err error) string {
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			return l
		}
	}
	if err != nil {
		return err.Error()
	}
	return "no output"
}

// ── Target test ─────────────────────────────────────────────────────────────

// SSHCheck is one line of the target checklist.
type SSHCheck struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Status string `json:"status"` // ok | warn | fail | skip
	Detail string `json:"detail,omitempty"`
	Fix    string `json:"fix,omitempty"`
}

var sshDial = func(addr string) error {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err == nil {
		c.Close()
	}
	return err
}

// TestSSHTarget checks, in order, everything a replication to t needs.
// A failed step skips the ones that depend on it.
func TestSSHTarget(t SSHTarget, dataset string) ([]SSHCheck, error) {
	if err := t.Normalize(); err != nil {
		return nil, err
	}
	dataset = strings.Trim(strings.TrimSpace(dataset), "/")
	if dataset != "" && !ValidRemoteDataset(dataset) {
		return nil, fmt.Errorf("%q is not a valid dataset path", dataset)
	}
	checks := []SSHCheck{
		{ID: "reach", Label: fmt.Sprintf("Port %d reachable", t.Port)},
		{ID: "hostkey", Label: "Host key pinned and unchanged"},
		{ID: "login", Label: "Login with this server's key"},
		{ID: "zfs", Label: "ZFS usable by " + t.User},
		{ID: "dataset", Label: "Destination dataset"},
	}
	skipRest := func(from int, why string) []SSHCheck {
		for i := from; i < len(checks); i++ {
			checks[i].Status, checks[i].Detail = "skip", why
		}
		return checks
	}

	if err := sshDial(net.JoinHostPort(t.Host, strconv.Itoa(t.Port))); err != nil {
		checks[0].Status, checks[0].Detail = "fail", err.Error()
		checks[0].Fix = "Check the address, the port and any firewall between the two servers."
		return skipRest(1, "server not reachable"), nil
	}
	checks[0].Status = "ok"

	keys, status, err := SSHHostKeyStatus(t)
	switch {
	case err != nil:
		checks[1].Status, checks[1].Detail = "fail", err.Error()
		return skipRest(2, "no SSH server"), nil
	case status == HostKeyNew:
		checks[1].Status, checks[1].Detail = "fail", "this server has never been authorized"
		checks[1].Fix = "Use \"Authorize on a server\" to confirm its host key and copy the key."
		return skipRest(2, "host key not pinned"), nil
	case status == HostKeyMismatch:
		checks[1].Status, checks[1].Detail = "fail", "the server presents a different host key than the pinned one"
		checks[1].Fix = "If the server was reinstalled, authorize it again and accept the new host key; otherwise do not connect."
		return skipRest(2, "host key changed"), nil
	}
	fps := make([]string, len(keys))
	for i, k := range keys {
		fps[i] = k.Type + " " + k.Fingerprint
	}
	checks[1].Status, checks[1].Detail = "ok", strings.Join(fps, ", ")

	id, err := GetSSHIdentity()
	if err != nil {
		return nil, err
	}
	base := sshBatchArgs(id.KeyPath, "", t)
	run := func(cmd string) (string, error) { return sshKeyRun(append(append([]string{}, base...), cmd)) }

	if out, err := run("echo ZNAS_OK"); err != nil || !strings.Contains(out, "ZNAS_OK") {
		checks[2].Status, checks[2].Detail = "fail", sshFirstLine(out, err)
		checks[2].Fix = "Use \"Authorize on a server\" to copy this server's public key to " + t.dest() + "."
		return skipRest(3, "key login failed"), nil
	}
	checks[2].Status = "ok"

	zfs := remoteZFSCmd(t.dest())
	out, err := run(zfs + " list -H -o name -d 0")
	if err != nil {
		checks[3].Status, checks[3].Detail = "fail", sshFirstLine(out, err)
		checks[3].Fix = zfsFailureFix(out, t.User)
		return skipRest(4, "zfs not usable"), nil
	}
	pools := strings.Fields(out)
	checks[3].Status = "ok"
	checks[3].Detail = "runs as " + zfs
	if len(pools) > 0 {
		checks[3].Detail += "; pools: " + strings.Join(pools, ", ")
	}

	if dataset == "" {
		checks[4].Status, checks[4].Detail = "skip", "no destination given"
		return checks, nil
	}
	if _, err := run(zfs + " list -H -o name " + shellQuote(dataset)); err == nil {
		checks[4].Status, checks[4].Detail = "ok", dataset+" exists"
		return checks, nil
	}
	slash := strings.LastIndex(dataset, "/")
	if slash < 0 {
		checks[4].Status, checks[4].Detail = "fail", "pool "+dataset+" does not exist"
		checks[4].Fix = "Pick a destination under one of the remote pools."
		return checks, nil
	}
	parent := dataset[:slash]
	if _, err := run(zfs + " list -H -o name " + shellQuote(parent)); err == nil {
		checks[4].Status, checks[4].Detail = "ok", dataset+" will be created under "+parent
		return checks, nil
	}
	checks[4].Status, checks[4].Detail = "fail", parent+" does not exist on the remote"
	checks[4].Fix = "Create " + parent + " on the remote first, or pick a destination whose parent exists."
	return checks, nil
}

func zfsFailureFix(out, remoteUser string) string {
	low := strings.ToLower(out)
	switch {
	case strings.Contains(low, "password is required") || strings.Contains(low, "terminal is required") || strings.Contains(low, "not allowed") || strings.Contains(low, "not in the sudoers"):
		return "On the remote, let " + remoteUser + " run zfs through sudo without a password: " +
			"echo \"" + remoteUser + " ALL=(root) NOPASSWD: $(command -v zfs)\" | sudo tee /etc/sudoers.d/znas-zfs"
	case strings.Contains(low, "sudo") && strings.Contains(low, "not found"):
		return "sudo is not installed on the remote: install it, or replicate as root."
	case strings.Contains(low, "not found"):
		return "ZFS is not installed on the remote server."
	}
	return "Run the same command on the remote to see why it fails."
}

// SSHAuthorizeOneLiner is what to paste on a server that refuses passwords.
func SSHAuthorizeOneLiner(pubKey string) string {
	return "mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo " + shellQuote(pubKey) +
		" >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
}

// ── Config backup ───────────────────────────────────────────────────────────

// SSHIdentityFiles returns the key pair and known_hosts for a config backup.
func SSHIdentityFiles() map[string][]byte {
	_, key, known, err := sshIdentityPaths()
	if err != nil {
		return nil
	}
	out := map[string][]byte{}
	for name, p := range map[string]string{"id_ed25519": key, "id_ed25519.pub": key + ".pub", "known_hosts": known} {
		if b, err := os.ReadFile(p); err == nil && len(b) > 0 {
			out[name] = b
		}
	}
	if out["id_ed25519"] == nil || out["id_ed25519.pub"] == nil {
		delete(out, "id_ed25519")
		delete(out, "id_ed25519.pub")
	}
	return out
}

// RestoreSSHIdentity puts a backed-up identity in place. The key pair is
// restored when this server has none or replaceKey is set (the local pair is
// then kept as .bak-<time>); known_hosts lines are always merged. It returns
// what it did, for the import log.
func RestoreSSHIdentity(files map[string][]byte, replaceKey bool) (string, error) {
	dir, key, known, err := sshIdentityPaths()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	var notes []string
	if priv, pub := files["id_ed25519"], files["id_ed25519.pub"]; priv != nil && pub != nil {
		cur, _ := os.ReadFile(key + ".pub")
		switch {
		case strings.TrimSpace(string(cur)) == strings.TrimSpace(string(pub)):
			notes = append(notes, "SSH key already in place")
		case len(cur) == 0 || replaceKey:
			if len(cur) > 0 {
				bak := key + ".bak-" + time.Now().Format("20060102-150405")
				os.Rename(key, bak)              //nolint:errcheck
				os.Rename(key+".pub", bak+".pub") //nolint:errcheck
			}
			if err := durable.WriteFile(key, priv, 0600); err != nil {
				return "", err
			}
			if err := durable.WriteFile(key+".pub", pub, 0644); err != nil {
				return "", err
			}
			notes = append(notes, "SSH key restored")
		default:
			notes = append(notes, "kept this server's own SSH key (re-authorize custom replication targets if they used the old one)")
		}
	}
	if kh := files["known_hosts"]; len(kh) > 0 {
		cur, _ := os.ReadFile(known)
		have := map[string]bool{}
		for _, l := range strings.Split(string(cur), "\n") {
			have[strings.TrimSpace(l)] = true
		}
		var add []string
		for _, l := range strings.Split(string(kh), "\n") {
			if l = strings.TrimSpace(l); l != "" && !have[l] {
				add = append(add, l)
				have[l] = true
			}
		}
		if len(add) > 0 {
			merged := strings.TrimRight(string(cur), "\n")
			if merged != "" {
				merged += "\n"
			}
			merged += strings.Join(add, "\n") + "\n"
			if err := durable.WriteFile(known, []byte(merged), 0600); err != nil {
				return "", err
			}
			notes = append(notes, fmt.Sprintf("%d pinned host key(s) added", len(add)))
		}
	}
	return strings.Join(notes, "; "), nil
}
