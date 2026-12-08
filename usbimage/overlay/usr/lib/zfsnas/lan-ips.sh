# shellcheck shell=sh
# lan-ips.sh — SOURCED by the console banner, the login banner and the
# network fallback. lan_ipv4s prints the IPv4 addresses a browser elsewhere
# on the network can actually reach: those held by a physical port, or by a
# bridge / VLAN / bond built on one.
#
# Left out: 127/8, 169.254/16 (link-local, what a port gives itself when no
# DHCP server answers) and the internal bridges with no physical port under
# them — the NAT network for guests (host-nat) comes up at boot with its own
# address, which used to be shown as the portal URL, or counted as "the box
# has an address", before any real port had one.

# _znas_on_phys IFACE DEPTH: true when IFACE is, or sits on, a physical port.
_znas_on_phys() {
    [ -e "/sys/class/net/$1/device" ] && return 0
    [ "$2" -ge 4 ] && return 1
    for _znas_l in /sys/class/net/"$1"/brif/* /sys/class/net/"$1"/lower_*; do
        [ -e "$_znas_l" ] || continue
        _znas_n=$(basename "$_znas_l")
        _znas_on_phys "${_znas_n#lower_}" $(($2 + 1)) && return 0
    done
    return 1
}

lan_ipv4s() {
    ip -4 -o addr show scope global 2>/dev/null | while read -r _ dev _ cidr _; do
        ip=${cidr%/*}
        case "$ip" in 127.*|169.254.*) continue ;; esac
        _znas_on_phys "${dev%@*}" 0 && echo "$ip"
    done
}
