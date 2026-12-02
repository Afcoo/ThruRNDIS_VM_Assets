# SPDX-FileCopyrightText: 2026 Afcoo
# SPDX-License-Identifier: GPL-2.0-or-later

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GATEWAY = ROOT / "script/initramfs/eth0-usb0-gateway"

SHELL_HARNESS = r'''
bb() {
    if [ "$*" = "cat /sys/class/net/usb0/carrier" ]; then
        printf '%s\n' "$USB0_CARRIER"
    else
        command "$@"
    fi
}
BB=bb
RNDIS_IFACE=usb0
RNDIS_RESOLV_CONF=$1

ip() {
    case "$*" in
        "-4 -o addr show dev usb0 scope global")
            echo "2: usb0 inet 192.168.42.2/24 scope global usb0"
            return 0
            ;;
        "-4 route get $4") routes=$MAIN_ROUTES ;;
        "-4 route get $4 from 192.168.42.2 oif usb0") routes=$RNDIS_ROUTES ;;
        *) return 2 ;;
    esac
    printf '%s\n' "$routes" | awk -v server="$4" '
        $1 == server || (($1 == "local" || $1 == "broadcast") && $2 == server) {
            print
            found = 1
            exit
        }
        END { exit !found }
    '
}
'''


def run_dns_server(
    servers: tuple[str, ...],
    *,
    main_routes: str,
    rndis_routes: str = "",
    carrier: str = "1",
) -> subprocess.CompletedProcess[str]:
    source = GATEWAY.read_text()
    dns_functions = source[
        source.index("interface_ipv4_cidr() {"):
        source.index("configure_rndis_ipv4() {")
    ]
    with tempfile.TemporaryDirectory() as temporary:
        resolv = Path(temporary) / "resolv.conf"
        # BusyBox's DHCP hook renders the IPv4 addresses from option 6 this way.
        resolv.write_text("".join(f"nameserver {address}\n" for address in servers))
        return subprocess.run(
            ["/bin/sh", "-c", SHELL_HARNESS + dns_functions + "\nrndis_dns_server", "sh", str(resolv)],
            text=True,
            capture_output=True,
            env={**os.environ, "USB0_CARRIER": carrier, "MAIN_ROUTES": main_routes,
                 "RNDIS_ROUTES": rndis_routes},
        )


class GatewayDnsTests(unittest.TestCase):
    def test_chooses_first_usable_dns_from_usb0_dhcp(self) -> None:
        fallback_route = "192.168.42.1 dev usb0 src 192.168.42.2"
        result = run_dns_server(
            ("192.168.42.2", "100.64.0.53", "192.168.42.1"),
            main_routes=(
                "local 192.168.42.2 dev lo src 192.168.42.2\n"
                "100.64.0.53 dev eth0\n"
                + fallback_route
            ),
            rndis_routes="100.64.0.53 via 192.168.42.1 dev usb0 src 192.168.42.2\n" + fallback_route,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "100.64.0.53")

    def test_rejects_subnet_broadcast_returned_by_usb0_dhcp(self) -> None:
        route = "broadcast 192.168.42.255 dev usb0 src 192.168.42.2"
        result = run_dns_server(
            ("192.168.42.255",),
            main_routes=route,
            rndis_routes=route,
        )
        self.assertEqual(result.returncode, 1, result.stderr)

    def test_rejects_dns_reachable_only_via_vznat(self) -> None:
        # A lease can advertise DNS without a router. The unbound lookup
        # succeeds via eth0 while the usb0-bound lookup has no route.
        result = run_dns_server(
            ("100.64.0.53",),
            main_routes="100.64.0.53 dev eth0",
        )
        self.assertEqual(result.returncode, 1, result.stderr)

    def test_rejects_lease_when_usb0_loses_carrier(self) -> None:
        result = run_dns_server(
            ("192.168.42.1",),
            main_routes="192.168.42.1 dev usb0 src 192.168.42.2",
            rndis_routes="192.168.42.1 dev usb0 src 192.168.42.2",
            carrier="0",
        )
        self.assertEqual(result.returncode, 1, result.stderr)


class VznatLeaseTests(unittest.TestCase):
    def test_announces_live_lease_after_configuring_the_fixed_host_link(self) -> None:
        source = (ROOT / "script/initramfs/init-network").read_text()
        settings = source[source.index("VZNAT_IFACE="):source.index("log() {")]
        functions = source[
            source.index("interface_ipv4_cidr() {"):
            source.index('\nlog_console "starting ThruRNDIS VZNAT network one-shot"')
        ].replace('"/tmp/udhcpc-$iface.log"', '"$TEST_TMP/udhcpc-$iface.log"')
        functions = functions.replace("/tmp/thrurndis-host-link-address.err", '"$TEST_TMP/host-link.err"')
        # These addresses stand in for one runtime-assigned test lease.
        probe = r'''
BB=command
log_console() { printf '%s\n' "$*"; }
wait_for_interface() { [ "$1" = eth0 ]; }
run_with_timeout() { [ "$2 $3 $4" = "udhcpc -i eth0" ]; }
ip() {
    case "$*" in
        "link set dev eth0 up") return 0 ;;
        "-4 -o addr show dev eth0 scope global")
            printf '2: eth0 inet %s scope global eth0\n' "$LEASE_CIDR" ;;
        "-4 route show default dev eth0")
            printf 'default via %s dev eth0\n' "$LEASE_GATEWAY" ;;
        "-4 address replace 192.168.100.1/24 dev eth0")
            echo "host link configured" ;;
        *) return 1 ;;
    esac
}
configure_vznat_ipv4 "$VZNAT_IFACE"
'''
        with tempfile.TemporaryDirectory() as temporary:
            result = subprocess.run(
                ["/bin/sh", "-c", settings + functions + probe],
                env={**os.environ, "TEST_TMP": temporary, "LEASE_CIDR": "192.0.2.42/24",
                     "LEASE_GATEWAY": "192.0.2.1"},
                capture_output=True, text=True,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        markers = [
            line for line in result.stdout.splitlines()
            if line == "host link configured" or line.startswith("THRURNDIS_VZNAT_")
        ]
        self.assertEqual(markers, [
            "host link configured",
            "THRURNDIS_VZNAT_IPV4=192.0.2.42",
            "THRURNDIS_VZNAT_CIDR=192.0.2.42/24",
            "THRURNDIS_VZNAT_GATEWAY=192.0.2.1",
        ])


if __name__ == "__main__":
    unittest.main()
