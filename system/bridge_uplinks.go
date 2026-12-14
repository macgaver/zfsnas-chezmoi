package system

// Bridge uplink self-heal.
//
// A VLAN bridge made by the portal is an Incus network whose uplink is a
// VLAN port named in bridge.external_interfaces. Incus attaches that port
// when it creates the bridge — but only if the port exists at that moment.
// At boot the two race (networking.service creates the VLAN ports, Incus the
// bridges), and an older portal version also wrote a post-up attach into
// /etc/network/interfaces that fails silently ("|| true") when the bridge is
// not there yet. When both miss, the bridge comes up with only the guests'
// ports in it and every instance on that VLAN is cut off, with no error
// anywhere.
//
// This check runs once Incus answers and then every few minutes: a port
// that exists but sits outside its bridge is put back in and brought up.

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const bridgeUplinkInterval = 2 * time.Minute

// bridgeUplinkNet is the part of an Incus network this check reads.
type bridgeUplinkNet struct {
	Name    string            `json:"name"`
	Type    string            `json:"type"`
	Managed bool              `json:"managed"`
	Config  map[string]string `json:"config"`
}

// uplinkAction is one port to put back in its bridge.
type uplinkAction struct {
	Port, Bridge string
}

// planBridgeUplinks lists the ports to re-attach. master(port) returns the
// bridge the port is in ("" = none) and whether the port exists; exists(br)
// whether the bridge does. A port in ANOTHER bridge is left alone: someone
// put it there on purpose. Missing ports are returned apart, for the log.
func planBridgeUplinks(nets []bridgeUplinkNet, master func(string) (string, bool), exists func(string) bool) (todo []uplinkAction, missing []uplinkAction) {
	for _, n := range nets {
		if !n.Managed || n.Type != "bridge" || !exists(n.Name) {
			continue
		}
		for _, port := range strings.Split(n.Config["bridge.external_interfaces"], ",") {
			port = strings.TrimSpace(port)
			if port == "" {
				continue
			}
			m, ok := master(port)
			switch {
			case !ok:
				missing = append(missing, uplinkAction{port, n.Name})
			case m == "":
				todo = append(todo, uplinkAction{port, n.Name})
			}
		}
	}
	return todo, missing
}

func sysMaster(port string) (string, bool) {
	if _, err := os.Stat("/sys/class/net/" + port); err != nil {
		return "", false
	}
	if t, err := os.Readlink("/sys/class/net/" + port + "/master"); err == nil {
		return filepath.Base(t), true
	}
	return "", true
}

func sysIfaceExists(name string) bool {
	_, err := os.Stat("/sys/class/net/" + name)
	return err == nil
}

var (
	uplinkMissingMu   sync.Mutex
	uplinkMissingSeen = map[string]bool{} // logged once per port+bridge
)

// HealBridgeUplinks re-attaches every VLAN uplink missing from its Incus
// bridge. Returns what it did, for the log.
func HealBridgeUplinks() ([]string, error) {
	var nets []bridgeUplinkNet
	if err := incusQuery("/1.0/networks?recursion=1", &nets); err != nil {
		return nil, err
	}
	todo, missing := planBridgeUplinks(nets, sysMaster, sysIfaceExists)
	uplinkMissingMu.Lock()
	for _, m := range missing {
		k := m.Port + ">" + m.Bridge
		if !uplinkMissingSeen[k] {
			uplinkMissingSeen[k] = true
			log.Printf("[bridge-uplink] %s: its uplink %s does not exist on this host (bridge.external_interfaces); instances on this bridge have no outside network", m.Bridge, m.Port)
		}
	}
	uplinkMissingMu.Unlock()
	var done []string
	for _, a := range todo {
		if out, err := exec.Command("sudo", "/usr/sbin/ip", "link", "set", a.Port, "master", a.Bridge).CombinedOutput(); err != nil {
			return done, fmt.Errorf("attach %s to %s: %s", a.Port, a.Bridge, strings.TrimSpace(string(out)))
		}
		exec.Command("sudo", "/usr/sbin/ip", "link", "set", a.Port, "up").Run() //nolint:errcheck
		done = append(done, a.Port+" → "+a.Bridge)
	}
	return done, nil
}

// StartBridgeUplinkHealer runs HealBridgeUplinks whenever ready() says Incus
// is usable: right away, then every couple of minutes.
func StartBridgeUplinkHealer(ready func() bool) {
	go func() {
		for {
			if !ready() { // Incus still starting: check again soon
				time.Sleep(10 * time.Second)
				continue
			}
			{
				done, err := HealBridgeUplinks()
				for _, d := range done {
					log.Printf("[bridge-uplink] re-attached %s (the port was outside its bridge: guests on it had no outside network)", d)
				}
				if err != nil {
					log.Printf("[bridge-uplink] %v", err)
				}
			}
			time.Sleep(bridgeUplinkInterval)
		}
	}()
}
