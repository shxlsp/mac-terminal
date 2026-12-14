#!/usr/bin/env python3
"""Bind resolution tests: "tailscale" auto-detect, explicit IPs,
and the fail-closed rejections (LAN / 0.0.0.0 / garbage / no tailnet).

Run: python3 tests/test_bind.py   (from the connector dir)
"""
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import server  # noqa: E402

IFCONFIG_MAC = """\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.1.23 netmask 0xffffff00 broadcast 192.168.1.255
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
\tinet 100.101.102.103 --> 100.101.102.103 netmask 0xffffffff
\tinet6 fd7a:115c:a1e0::1 prefixlen 128
"""


class BindTest(unittest.TestCase):
    def test_parse_ifconfig_picks_only_tailnet(self):
        self.assertEqual(server._parse_tailnet_addresses(IFCONFIG_MAC),
                         ["100.101.102.103"])

    def test_parse_ifconfig_dedupes_and_ignores_junk(self):
        text = ("inet 100.64.0.5 netmask 0xffffffff\n"
                "inet 100.64.0.5 --> 100.64.0.5\n"
                "inet 999.1.1.1 netmask 0x0\n"
                "inet 8.8.8.8 netmask 0xffffff00\n")
        self.assertEqual(server._parse_tailnet_addresses(text),
                         ["100.64.0.5"])

    def test_tailscale_autodetect_single(self):
        with mock.patch.object(server, "_tailnet_addresses",
                               return_value=["100.101.102.103"]):
            self.assertEqual(server._resolve_bind("tailscale"),
                             "100.101.102.103")

    def test_tailscale_not_connected_fails_closed(self):
        with mock.patch.object(server, "_tailnet_addresses",
                               return_value=[]):
            with self.assertRaises(SystemExit) as cm:
                server._resolve_bind("tailscale")
            self.assertIn("no 100.64.0.0/10 address", str(cm.exception))

    def test_tailscale_ambiguous_fails_closed(self):
        with mock.patch.object(server, "_tailnet_addresses",
                               return_value=["100.64.0.5", "100.64.0.6"]):
            with self.assertRaises(SystemExit):
                server._resolve_bind("tailscale")

    def test_explicit_loopback_and_tailnet_ok(self):
        self.assertEqual(server._resolve_bind("127.0.0.1"), "127.0.0.1")
        self.assertEqual(server._resolve_bind("100.64.0.9"),
                         "100.64.0.9")

    def test_lan_wildcard_and_garbage_rejected(self):
        for bad in ("0.0.0.0", "192.168.1.23", "10.0.0.8",
                    "not-an-ip", "", None):
            with self.assertRaises(SystemExit, msg=repr(bad)):
                server._resolve_bind(bad)


if __name__ == "__main__":
    unittest.main(verbosity=2)
