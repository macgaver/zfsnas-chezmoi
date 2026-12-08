#!/bin/sh
# Writes the TTY login banner (/etc/issue.d/zfsnas.issue) with the portal URL.
#
#   --boot  run from boot, before the network is up: redraw every 2 s with
#           each port's state and the time spent waiting, switch to the URL
#           the moment ANY port gets a real address (one port waiting on a
#           DHCP server that never answers must not hide the URL of another
#           port that already has one), then follow the portal until it
#           answers. Hands over to the 30 s refresh timer when done.
#   (none)  one refresh, from the timer.
. /usr/lib/zfsnas/lan-ips.sh

PORT=$(python3 -c 'import json,sys;print(json.load(open("/opt/zfsnas/config/config.json")).get("port",""))' 2>/dev/null)
[ -n "$PORT" ] || PORT=8443
VER=$(sed -n 's/^appliance_version=//p' /etc/zfsnas-release 2>/dev/null)
[ -n "$VER" ] || VER=$(sed -n 's/^version=//p' /etc/zfsnas-release 2>/dev/null)
ISSUE=/etc/issue.d/zfsnas.issue
BOOTFLAG=/run/zfsnas-banner-boot
# The login prompt reprints the banner below the previous one on each
# update (agetty --noclear): start it with "home + clear screen" so a
# redraw replaces the screen instead of scrolling it.
CLEAR=$(printf '\033[H\033[2J')

# Before the first admin exists the portal only serves the setup wizard, so
# point the console straight at /setup — otherwise the first thing a new user
# sees is a login form they have no account for.
first_run() {
    [ -s /opt/zfsnas/config/users.json ] || return 0
    case "$(tr -d ' \n\t' < /opt/zfsnas/config/users.json)" in
        ""|"[]"|"{}") return 0 ;;
    esac
    return 1
}

portal_up() { ss -Hltn "sport = :$PORT" 2>/dev/null | grep -q .; }

# One line per physical port: "vmbr0 (enp3s0)  <state>".
port_lines() {
    for d in /sys/class/net/*; do
        n=$(basename "$d")
        [ -e "$d/device" ] || continue
        case "$n" in lo|vmbr*|lxdbr*|br-*|virbr*|docker*|veth*|tap*|tun*|bond*|team*) continue ;; esac
        label=$n
        if [ -e "$d/master" ]; then
            label="$(basename "$(readlink "$d/master")") ($n)"
        fi
        # Not brought up yet (flags lack IFF_UP): the link is unknown, a
        # cable may well be there.
        if [ $(( $(cat "$d/flags" 2>/dev/null || echo 0) & 1 )) -eq 0 ]; then
            st="starting"
        elif [ "$(cat "$d/carrier" 2>/dev/null || echo 0)" = "1" ]; then
            st="cable connected, waiting for an address (DHCP)"
        else
            # Also what a port shows for a few seconds while its link
            # negotiates, so not a flat "no cable".
            st="no link yet (check the cable)"
        fi
        printf '      %-24s %s\n' "$label" "$st"
    done
}

render() { # $1 = seconds waited (boot mode) or ""
    IPS=$(lan_ipv4s)
    if first_run; then PATHPART="/setup"; else PATHPART=""; fi
    echo "$CLEAR"
    echo "  ZNAS Appliance ${VER}"
    if [ -n "$IPS" ]; then
        if first_run; then echo "  First run — create your admin account at:"
        else echo "  Open the portal in a browser:"; fi
        echo "$IPS" | sed "s|^|      https://|; s|\$|:${PORT}${PATHPART}|"
        portal_up || echo "  (the portal is still starting: the page answers in a moment)"
    elif [ -n "$1" ]; then
        printf '  Waiting for a network address... %d:%02d\n' $(($1 / 60)) $(($1 % 60))
        port_lines
        echo "  The portal address shows here as soon as one port gets one."
    else
        echo "  No network address yet — check the cable and that a DHCP"
        echo "  server answers on this network. Ports:"
        port_lines
    fi
    echo "  SSH is locked until you set a root password in Portal Settings."
    echo ""
}

publish() { # stdin → $ISSUE, redraw the consoles only when it changed
    mkdir -p /etc/issue.d
    NEW=$(mktemp)
    cat > "$NEW"
    if cmp -s "$NEW" "$ISSUE"; then
        rm -f "$NEW"
    else
        mv "$NEW" "$ISSUE"
        chmod 644 "$ISSUE"
        agetty --reload 2>/dev/null || true
    fi
}

if [ "$1" = "--boot" ]; then
    echo $$ > "$BOOTFLAG"
    trap 'rm -f "$BOOTFLAG"' EXIT
    t=0
    # Up to 10 min for an address, then up to 5 more for the portal; the
    # timer keeps the banner current afterwards.
    while [ -z "$(lan_ipv4s)" ] && [ $t -lt 600 ]; do
        render "$t" | publish
        sleep 2; t=$((t + 2))
    done
    u=0
    until portal_up || [ $u -ge 300 ] || [ -z "$(lan_ipv4s)" ]; do
        render "" | publish
        sleep 2; u=$((u + 2))
    done
    render "" | publish
    exit 0
fi

# Timer run: leave the screen to the boot loop while it runs.
if [ -s "$BOOTFLAG" ] && kill -0 "$(cat "$BOOTFLAG")" 2>/dev/null; then
    exit 0
fi
render "" | publish
