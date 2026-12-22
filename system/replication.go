package system

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
	"zfsnas/internal/config"
)

// RunReplication sends a snapshot to a remote host (zfs send | ssh zfs receive).
//
// existingSnap, if non-empty, is the "dataset@snap" to send (made by the
// scheduler); otherwise a new snapshot is created. The incremental base is
// the newest snapshot both sides hold (task.LastSnap is only a hint). When
// the destination holds snapshots or data that would be lost, the run stops
// with a *ReplicationConfirmError unless allowDestroy is set.
// Returns the sent snapshot's suffix (after "@") for task.LastSnap.
func RunReplication(task *config.ReplicationTask, send func(string), existingSnap string, allowDestroy bool) (snapSuffix string, err error) {
	sshTarget := ReplicationSSHTarget(task.RemoteUser, task.RemoteHost)

	var fullSnapName string // dataset@snapname — used in zfs send
	sendSnap := ""          // suffix when the snapshot already exists
	if existingSnap != "" {
		fullSnapName = existingSnap
		snapSuffix = existingSnap
		if at := strings.LastIndex(existingSnap, "@"); at >= 0 {
			snapSuffix = existingSnap[at+1:]
		}
		sendSnap = snapSuffix
	} else {
		snapSuffix = fmt.Sprintf("zfsnas-rep-%s-%s", task.ID[:8], time.Now().UTC().Format("20060102T150405Z"))
		fullSnapName = task.SourceDataset + "@" + snapSuffix
	}

	// What the destination holds decides the base (#195) — before any
	// snapshot is made, so a run stopped for confirmation leaves nothing.
	plan, err := replPrepare(sshTarget, task.SourceDataset, task.RemoteDataset, sendSnap, task.LastSnap, task.Recursive, allowDestroy, send)
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			replUndoClear(sshTarget, task.RemoteDataset, plan, send)
		}
	}()
	if plan.Mode == replUpToDate {
		return snapSuffix, nil
	}

	if existingSnap != "" {
		send(fmt.Sprintf("Replicating existing snapshot: %s", fullSnapName))
	} else {
		send(fmt.Sprintf("Creating snapshot: %s", fullSnapName))
		snapArgs := []string{"snapshot"}
		if task.Recursive {
			snapArgs = append(snapArgs, "-r")
		}
		snapArgs = append(snapArgs, fullSnapName)
		if out, snapErr := exec.Command("sudo", append([]string{"zfs"}, snapArgs...)...).CombinedOutput(); snapErr != nil {
			return "", fmt.Errorf("zfs snapshot failed: %w: %s", snapErr, strings.TrimSpace(string(out)))
		}
		send("Snapshot created.")
	}

	// Detect encryption on the source dataset so we can send raw (-w).
	// Raw mode preserves encrypted blocks end-to-end; it also makes -c redundant.
	rawSend := datasetIsEncrypted(task.SourceDataset)
	if rawSend {
		send("Encrypted dataset detected — using raw send (-w)")
	}

	sendArgs := []string{"send"}
	if task.Recursive {
		sendArgs = append(sendArgs, "-R")
	}
	if rawSend {
		sendArgs = append(sendArgs, "-w")
	} else if task.Compressed {
		sendArgs = append(sendArgs, "-c")
	}
	if plan.Mode == replIncremental {
		sendArgs = append(sendArgs, "-I", task.SourceDataset+"@"+plan.Base)
	}
	sendArgs = append(sendArgs, fullSnapName)

	receiveCmd := fmt.Sprintf("%s receive -F %s", remoteZFSCmd(sshTarget), shellQuote(task.RemoteDataset))

	send(fmt.Sprintf("sudo zfs %s → ssh %s %s", strings.Join(sendArgs, " "), sshTarget, receiveCmd))
	send("─────────────────────────────────────────")

	// Use two separate commands piped together via os.Pipe — no sh -c.
	// StrictHostKeyChecking is intentionally omitted so SSH validates the host key.
	zfsSendCmd := exec.Command("sudo", append([]string{"zfs"}, sendArgs...)...)
	sshCmd := exec.Command("ssh", append(replicationSSHOpts(), sshTarget, receiveCmd)...)

	// Wire zfs-send stdout → ssh stdin via an OS pipe.
	dataR, dataW, pipeErr := os.Pipe()
	if pipeErr != nil {
		return "", fmt.Errorf("pipe: %w", pipeErr)
	}
	zfsSendCmd.Stdout = dataW
	sshCmd.Stdin = dataR

	// Capture stderr from each command separately.
	var sendStderr, sshStderr bytes.Buffer
	zfsSendCmd.Stderr = &sendStderr
	sshCmd.Stderr = &sshStderr

	// Start ssh first so it is ready to receive before the stream begins.
	if startErr := sshCmd.Start(); startErr != nil {
		dataR.Close()
		dataW.Close()
		return "", fmt.Errorf("start ssh: %w", startErr)
	}
	if startErr := zfsSendCmd.Start(); startErr != nil {
		dataW.Close()
		dataR.Close()
		sshCmd.Process.Kill()
		sshCmd.Wait()
		return "", fmt.Errorf("start zfs send: %w", startErr)
	}

	// Close parent copies — each child process has its own fd.
	dataW.Close()
	dataR.Close()

	// Wait for zfs send first; its exit closes the pipe which signals ssh EOF.
	sendWaitErr := zfsSendCmd.Wait()
	sshWaitErr := sshCmd.Wait()

	// Relay any captured stderr output.
	for _, l := range strings.Split(strings.TrimSpace(sendStderr.String()), "\n") {
		if strings.TrimSpace(l) != "" {
			send(l)
		}
	}
	for _, l := range strings.Split(strings.TrimSpace(sshStderr.String()), "\n") {
		if strings.TrimSpace(l) != "" {
			send(l)
		}
	}

	// A broken pipe on `zfs send` means the ssh receiver closed the pipe
	// first — i.e. ssh failed (auth/unreachable host, remote `zfs receive`
	// error) and the send is only reporting the downstream symptom. When
	// that's the case, surface the ssh error (the real cause) instead of the
	// misleading "zfs send failed: signal: broken pipe". Only a send failure
	// that is NOT a broken pipe (dataset missing, local permission, …) is
	// reported as a send failure ahead of ssh.
	sendBrokenPipe := sendWaitErr != nil && strings.Contains(sendWaitErr.Error(), "broken pipe")
	if sendWaitErr != nil && !sendBrokenPipe {
		if msg := strings.TrimSpace(sendStderr.String()); msg != "" {
			return "", fmt.Errorf("zfs send failed: %w: %s", sendWaitErr, msg)
		}
		return "", fmt.Errorf("zfs send failed: %w", sendWaitErr)
	}
	if sshWaitErr != nil {
		sshErrMsg := strings.TrimSpace(sshStderr.String())
		if strings.Contains(sshErrMsg, "Host key verification failed") ||
			strings.Contains(sshErrMsg, "REMOTE HOST IDENTIFICATION HAS CHANGED") {
			return "", fmt.Errorf("SSH host key not trusted for %s. Accept it first: ssh-keyscan %s >> ~/.ssh/known_hosts", task.RemoteHost, task.RemoteHost)
		}
		return "", fmt.Errorf("replication failed: %w: %s", sshWaitErr, sshErrMsg)
	}
	// Broken-pipe send with no ssh error recorded (rare): still surface it
	// rather than returning success.
	if sendWaitErr != nil {
		return "", fmt.Errorf("zfs send failed: %w", sendWaitErr)
	}
	replRestoreProps(sshTarget, task.RemoteDataset, plan.Restore, send)

	return snapSuffix, nil
}

// ReplicationSSHTarget is the ssh destination a replication reaches its
// host through; the user defaults to root.
func ReplicationSSHTarget(user, host string) string {
	if user == "" {
		user = "root"
	}
	return user + "@" + host
}

// replicationSSHOpts are the ssh options for scheduled replication. A target
// seen for the first time (typically an InterLink peer picked in a snapshot
// policy) is trusted on first use, like the other InterLink transfers
// (sshHostKeyOpts with no pinned keys); a host whose key later changes is
// still refused. Without it the very first run failed with "Host key
// verification failed" and the user had to run ssh-keyscan by hand.
func replicationSSHOpts() []string {
	opts := []string{"-o", "BatchMode=yes"}
	for _, o := range sshHostKeyOpts("") {
		opts = append(opts, "-o", o)
	}
	return opts
}
