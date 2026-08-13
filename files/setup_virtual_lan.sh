#!/usr/bin/env bash
#
# setup_virtual_lan.sh
# ---------------------
# Creates local dummy network interfaces carrying the real device IPs
# (192.168.1.201 / .202 by default) so your attendance software can connect
# to "the real IPs" while actually talking to zk_virtual_device.py running
# on this machine. Linux only (uses `ip link ... type dummy`).
#
# USAGE (needs root):
#   sudo ./setup_virtual_lan.sh up
#   sudo ./setup_virtual_lan.sh down
#   sudo ./setup_virtual_lan.sh status
#
#   sudo ./setup_virtual_lan.sh up --enter-ip 192.168.1.201 --exit-ip 192.168.1.202 --prefix 24
#
# WHY A DUMMY INTERFACE INSTEAD OF JUST BINDING 0.0.0.0:
#   If your software is hardcoded to connect to 192.168.1.201:4370, the OS
#   needs a local route to that address -- otherwise it'll try to send the
#   SYN out your real LAN interface and get nothing back (or hit an actual
#   device with that IP, if one exists). A dummy interface makes the kernel
#   treat that IP as local, so the connection loops back to
#   zk_virtual_device.py instantly, with no real network involved.
#
set -euo pipefail

IFACE="zkvirt0"
ENTER_IP="192.168.1.201"
EXIT_IP="192.168.1.202"
PREFIX="24"

usage() {
    echo "Usage: sudo $0 {up|down|status} [--enter-ip IP] [--exit-ip IP] [--prefix N] [--iface NAME]"
    exit 1
}

[ $# -ge 1 ] || usage
ACTION="$1"; shift

while [ $# -gt 0 ]; do
    case "$1" in
        --enter-ip) ENTER_IP="$2"; shift 2 ;;
        --exit-ip)  EXIT_IP="$2"; shift 2 ;;
        --prefix)   PREFIX="$2"; shift 2 ;;
        --iface)    IFACE="$2"; shift 2 ;;
        *) echo "unknown arg: $1"; usage ;;
    esac
done

require_root() {
    if [ "$(id -u)" -ne 0 ]; then
        echo "This needs root (it creates a network interface). Re-run with sudo." >&2
        exit 1
    fi
}

case "$ACTION" in
    up)
        require_root
        if ip link show "$IFACE" &>/dev/null; then
            echo "Interface $IFACE already exists, skipping creation."
        else
            ip link add "$IFACE" type dummy
        fi
        ip link set "$IFACE" up
        # 'ip addr add' is idempotent-ish; ignore "already exists" errors
        ip addr add "${ENTER_IP}/${PREFIX}" dev "$IFACE" 2>/dev/null || true
        ip addr add "${EXIT_IP}/${PREFIX}"  dev "$IFACE" 2>/dev/null || true
        echo "Up. $IFACE now carries:"
        ip -4 addr show dev "$IFACE" | grep inet
        echo
        echo "Test with:  ping -c1 $ENTER_IP   and   ping -c1 $EXIT_IP"
        echo "Then run:   sudo python3 zk_virtual_device.py --enter-ip $ENTER_IP --exit-ip $EXIT_IP"
        ;;
    down)
        require_root
        if ip link show "$IFACE" &>/dev/null; then
            ip link delete "$IFACE"
            echo "Removed $IFACE."
        else
            echo "$IFACE does not exist, nothing to do."
        fi
        ;;
    status)
        if ip link show "$IFACE" &>/dev/null; then
            echo "$IFACE exists:"
            ip -4 addr show dev "$IFACE"
        else
            echo "$IFACE does not exist."
        fi
        ;;
    *)
        usage
        ;;
esac
