# SPDX-FileCopyrightText: 2026 Afcoo
# SPDX-License-Identifier: GPL-2.0-or-later

from __future__ import annotations

import os
import shlex
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "script/initramfs/port-forwarding"
GATEWAY = ROOT / "script/initramfs/eth0-usb0-gateway"
sys.path.insert(0, str(ROOT / "script/lib"))

import build_assets  # noqa: E402

SHELL_HARNESS = r'''
bb() {
    if [ "$*" = "cat /proc/cmdline" ]; then
        printf '%s\n' "$BOOT_ARGUMENTS"
    else
        command "$@"
    fi
}
log_console() { printf '%s\n' "$*" >&2; }
BB=bb
PORT_FORWARDING_MODULE="$1$PORT_FORWARDING_MODULE"
RNDIS_RESOLV_CONF="$1/resolv.conf"
'''

NFT_HARNESS = r'''
load_netfilter_modules() { :; }

# Keep only the rules submitted in the gateway's transaction. The list commands
# return that set or chain in the format used by nft's status checks.
nft() {
    case "$*" in
        "delete table ip thrurndis") rm -f "$NFT_RULESET"; return ;;
        "-f -")
            [ "$NFT_INSTALL_FAIL" = 0 ] || return 1
            tee "$NFT_RULESET"
            return
            ;;
        "list set ip thrurndis thrurndis_forwarded_ports")
            section="set thrurndis_forwarded_ports" ;;
        "list chain ip thrurndis "*) section="chain $5" ;;
        *) return 1 ;;
    esac
    awk -v section="$section {" '
        index($0, section) { found = 1 }
        found {
            sub(/ counter /, " counter packets 0 bytes 0 ")
            sub(/ct state new,established/, "ct state established,new")
            print
            if ($1 == "}") { exit }
        }
        END { exit !found }
    ' "$NFT_RULESET"
}
'''

GATEWAY_HARNESS = r'''
# Model a present host link and a usb0 DHCP lease with separate gateway and DNS addresses.
wait_for_interface() { [ "$1" = eth0 ]; }
interface_has_ipv4_cidr() { [ "$*" = "eth0 192.168.100.1/24" ]; }
ensure_rndis_gateway() { [ "$1" = usb0 ] && printf '192.168.42.1'; }
rndis_dns_server() { printf '192.168.42.53'; }
interface_ipv4_address() { [ "$1" = usb0 ] && printf '192.168.42.2'; }
enable_ipv4_forwarding() { :; }
ip() {
    case "$1 $2" in
        "rule add") printf 'ip %s\n' "$*" ;;
        "rule delete") return 1 ;;
        "route replace"|"route flush") return 0 ;;
        *) return 2 ;;
    esac
}
clear_gateway_state() { nft delete table ip "$NFT_TABLE"; }
gateway_status() { [ "$USB0_STILL_PRESENT" = 1 ]; }
(gateway_up) && (gateway_down)
'''


def run_guest_shell(
    *,
    ports: str = "",
    install_failure: bool = False,
    usb0_still_present: bool = True,
) -> subprocess.CompletedProcess[str]:
    gateway = GATEWAY.read_text()
    settings = gateway[:gateway.index("\nlog() {")]
    functions = gateway[
        gateway.index('if [ ! -r "$PORT_FORWARDING_MODULE" ]; then'):
        gateway.index('\ncase "${1:-up}" in')
    ]
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        functions = functions.replace("/tmp/thrurndis-", f"{shlex.quote(temporary)}/thrurndis-")
        build_assets.install_project_files(root, {})
        return subprocess.run(
            ["/bin/sh", "-c", settings + SHELL_HARNESS + functions + NFT_HARNESS + GATEWAY_HARNESS,
             "sh", str(root)],
            text=True,
            capture_output=True,
            env={
                **os.environ,
                "BOOT_ARGUMENTS": f"console=hvc0 thrurndis.port_forward={ports}" if ports else "console=hvc0",
                "NFT_RULESET": str(root / "nftables"),
                "NFT_INSTALL_FAIL": "1" if install_failure else "0",
                "USB0_STILL_PRESENT": "1" if usb0_still_present else "0",
            },
        )


def console_markers(result: subprocess.CompletedProcess[str]) -> list[str]:
    return [line for line in result.stderr.splitlines() if line.startswith("THRURNDIS_")]


class PortForwardingTests(unittest.TestCase):
    def test_sourced_module_is_packaged_with_project_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            owners: dict[str, str] = {}
            build_assets.install_project_files(root, owners)
            installed = root / "usr/local/libexec/thrurndis/port-forwarding"

            self.assertEqual(installed.read_bytes(), MODULE.read_bytes())
            self.assertEqual(stat.S_IMODE(installed.stat().st_mode), 0o644)
            self.assertEqual(owners[str(installed.relative_to(root))], "project")

    def test_gateway_transaction_keeps_dns_and_optional_tcp_udp_forwarding(self) -> None:
        for ports in ("", "53,5050,6550-6557"):
            with self.subTest(ports=ports):
                result = run_guest_shell(ports=ports)
                self.assertEqual(result.returncode, 0, result.stderr)
                pending = f"pending:{ports}" if ports else "inactive"
                active = f"active:{ports}" if ports else "inactive"
                self.assertEqual(console_markers(result), [
                    "THRURNDIS_RNDIS_ROUTE_READY=0",
                    "THRURNDIS_RNDIS_IPV4=",
                    f"THRURNDIS_PORT_FORWARD_STATE={pending}",
                    "THRURNDIS_RNDIS_IPV4=192.168.42.2",
                    "THRURNDIS_RNDIS_ROUTE_READY=1",
                    f"THRURNDIS_PORT_FORWARD_STATE={active}",
                    "THRURNDIS_RNDIS_ROUTE_READY=0",
                    "THRURNDIS_RNDIS_IPV4=",
                    f"THRURNDIS_PORT_FORWARD_STATE={pending}",
                ])
                self.assertIn(
                    "ip rule add priority 1000 from 192.168.100.2/32 iif eth0 table 100\n",
                    result.stdout,
                )
                ruleset = result.stdout
                self.assertEqual(ruleset.count("table ip thrurndis {"), 1)
                gateway_ingress = 'iifname "eth0" ip daddr 192.168.100.1'
                for protocol in ("tcp", "udp"):
                    dns_rule = (
                        f"ip saddr 192.168.100.2/32 {gateway_ingress} "
                        f"{protocol} dport 53 dnat to 192.168.42.53\n"
                    )
                    self.assertIn(dns_rule, ruleset)
                    if ports:
                        device_forward = (
                            f"ip saddr 192.168.100.2 {gateway_ingress} "
                            f"{protocol} dport @thrurndis_forwarded_ports counter dnat to 192.168.42.1\n"
                        )
                        self.assertIn(device_forward, ruleset)
                        self.assertLess(ruleset.index(dns_rule), ruleset.index(device_forward))
                self.assertIn('ip saddr 192.168.100.2/32 iifname "eth0" oifname "usb0" accept\n', ruleset)
                self.assertIn('ip saddr 192.168.100.2/32 iifname "eth0" oifname "usb0" masquerade\n', ruleset)
                self.assertIn(
                    'ip daddr 192.168.100.2/32 iifname "usb0" oifname "eth0" '
                    'ct state established,related accept\n',
                    ruleset,
                )

                if not ports:
                    self.assertNotIn("inet_service", ruleset)
                    self.assertNotIn('iifname "usb0" tcp dport', ruleset)
                    self.assertNotIn('iifname "usb0" udp dport', ruleset)
                    self.assertNotIn("dnat to 192.168.42.1", ruleset)
                    continue

                self.assertEqual(ruleset.count("type inet_service"), 1)
                self.assertIn("flags interval", ruleset)
                self.assertIn("elements = { 53, 5050, 6550-6557 }", ruleset)
                for protocol in ("tcp", "udp"):
                    port_match = f"{protocol} dport @thrurndis_forwarded_ports"
                    host_link = 'iifname "usb0" oifname "eth0" ip daddr 192.168.100.2'
                    self.assertIn(f'iifname "usb0" {port_match} counter dnat to 192.168.100.2\n', ruleset)
                    self.assertIn(f'{host_link} {port_match} ct state new,established counter accept\n', ruleset)
                    self.assertIn(f'{host_link} {port_match} counter snat to 192.168.100.1\n', ruleset)

    def test_gateway_reports_failed_nftables_installation(self) -> None:
        result = run_guest_shell(ports="8080", install_failure=True)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(console_markers(result), [
            "THRURNDIS_RNDIS_ROUTE_READY=0",
            "THRURNDIS_RNDIS_IPV4=",
            "THRURNDIS_PORT_FORWARD_STATE=pending:8080",
            "THRURNDIS_PORT_FORWARD_STATE=error:nft-install",
        ])

    def test_gateway_withholds_readiness_if_usb0_disappears_during_setup(self) -> None:
        result = run_guest_shell(ports="8080", usb0_still_present=False)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(console_markers(result), [
            "THRURNDIS_RNDIS_ROUTE_READY=0",
            "THRURNDIS_RNDIS_IPV4=",
            "THRURNDIS_PORT_FORWARD_STATE=pending:8080",
        ])


if __name__ == "__main__":
    unittest.main()
