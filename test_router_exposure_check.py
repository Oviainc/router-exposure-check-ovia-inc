#!/usr/bin/env python3
# Copyright (c) 2026 OVIA. All rights reserved.
# Developed and owned by OVIA. OVIA retains all licensing rights.
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "router_exposure_check.py")
sys.path.insert(0, HERE)
import router_exposure_check as rx


def dev(**kw):
    base = {"name": "d", "brand": "", "model": "", "wifi_driver": "",
            "dropbear_version": "", "libtomcrypt": "",
            "host_key_types": []}
    base.update(kw)
    return rx.check_device(base)


class TestVersionParse(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(rx.parse_dropbear_version("2026.95"),
                         (2026, 95))

    def test_prefixed(self):
        self.assertEqual(rx.parse_dropbear_version("dropbear 2024.86"),
                         (2024, 86))

    def test_old_three_part(self):
        self.assertEqual(rx.parse_dropbear_version("2013.62"),
                         (2013, 62))

    def test_garbage_none(self):
        self.assertIsNone(rx.parse_dropbear_version("abc"))

    def test_empty_none(self):
        self.assertIsNone(rx.parse_dropbear_version(""))


class TestMediaTek(unittest.TestCase):
    def test_mt_wifi_exposed(self):
        self.assertEqual(rx.mediatek_state({"wifi_driver": "mt_wifi"})[0],
                         "EXPOSED")

    def test_mt76_not_affected(self):
        self.assertEqual(rx.mediatek_state({"wifi_driver": "mt76"})[0],
                         "NOT AFFECTED VIA THIS DRIVER")

    def test_other_driver_unknown(self):
        self.assertEqual(rx.mediatek_state({"wifi_driver": "brcmfmac"})[0],
                         "UNKNOWN")

    def test_missing_driver_unknown(self):
        self.assertEqual(rx.mediatek_state({})[0], "UNKNOWN")

    def test_case_insensitive(self):
        self.assertEqual(rx.mediatek_state({"wifi_driver": "MT_WIFI"})[0],
                         "EXPOSED")


class TestDropbear(unittest.TestCase):
    def test_not_present(self):
        self.assertEqual(rx.dropbear_state({"dropbear": False})[0],
                         "NOT PRESENT")

    def test_old_version_ecdsa_exposed(self):
        s = rx.dropbear_state({"dropbear_version": "2024.86",
                               "host_key_types": ["ecdsa-sha2-nistp256"]})
        self.assertEqual(s[0], "EXPOSED")

    def test_old_version_no_keys_still_exposed_with_note(self):
        s = rx.dropbear_state({"dropbear_version": "2020.81"})
        self.assertEqual(s[0], "EXPOSED")
        self.assertIn("assumes ECDSA", s[1])

    def test_old_version_ed25519_only_not_affected(self):
        s = rx.dropbear_state({"dropbear_version": "2024.86",
                               "host_key_types": ["ssh-ed25519"]})
        self.assertEqual(s[0], "NOT AFFECTED VIA THIS PATH")

    def test_old_version_rsa_only_not_affected(self):
        s = rx.dropbear_state({"dropbear_version": "2024.86",
                               "host_key_types": ["ssh-rsa"]})
        self.assertEqual(s[0], "NOT AFFECTED VIA THIS PATH")

    def test_fixed_bundled_patched(self):
        s = rx.dropbear_state({"dropbear_version": "2026.95",
                               "libtomcrypt": "bundled",
                               "host_key_types": ["ecdsa-sha2-nistp256"]})
        self.assertEqual(s[0], "PATCHED")

    def test_fixed_system_unpatched_still_exposed(self):
        s = rx.dropbear_state({"dropbear_version": "2026.95",
                               "libtomcrypt": "system",
                               "libtomcrypt_patched": False,
                               "host_key_types": ["ecdsa-sha2-nistp256"]})
        self.assertEqual(s[0], "STILL EXPOSED")
        self.assertIn("version number", s[1])

    def test_fixed_system_patched_flag(self):
        s = rx.dropbear_state({"dropbear_version": "2026.95",
                               "libtomcrypt": "system",
                               "libtomcrypt_patched": True,
                               "host_key_types": ["ecdsa-sha2-nistp384"]})
        self.assertEqual(s[0], "PATCHED-PER-DISTRO")

    def test_fixed_system_patched_label(self):
        s = rx.dropbear_state({"dropbear_version": "2026.95",
                               "libtomcrypt": "system-patched",
                               "host_key_types": ["ecdsa-sha2-nistp256"]})
        self.assertEqual(s[0], "PATCHED-PER-DISTRO")

    def test_fixed_system_unknown_library(self):
        s = rx.dropbear_state({"dropbear_version": "2026.95",
                               "libtomcrypt": "system",
                               "host_key_types": ["ecdsa-sha2-nistp256"]})
        self.assertEqual(s[0], "UNKNOWN")
        self.assertIn("cannot settle", s[1])

    def test_fixed_no_linkage_unknown(self):
        s = rx.dropbear_state({"dropbear_version": "2026.95",
                               "host_key_types": ["ecdsa-sha2-nistp256"]})
        self.assertEqual(s[0], "UNKNOWN")

    def test_unreadable_version_unknown(self):
        s = rx.dropbear_state({"dropbear_version": "custom-build"})
        self.assertEqual(s[0], "UNKNOWN")

    def test_boundary_2026_94_exposed(self):
        s = rx.dropbear_state({"dropbear_version": "2026.94",
                               "host_key_types": ["ecdsa-sha2-nistp521"]})
        self.assertEqual(s[0], "EXPOSED")


class TestDeviceAndRun(unittest.TestCase):
    def test_worst_wins_mt(self):
        r = dev(wifi_driver="mt_wifi", dropbear=False)
        self.assertEqual(r["verdict"], "EXPOSED")

    def test_worst_wins_still_exposed(self):
        r = dev(wifi_driver="mt76", dropbear_version="2026.95",
                libtomcrypt="system", libtomcrypt_patched=False,
                host_key_types=["ecdsa-sha2-nistp256"])
        self.assertEqual(r["verdict"], "STILL EXPOSED")

    def test_run_exit1_on_exposed(self):
        rep = rx.run([{"name": "a", "wifi_driver": "mt_wifi"}])
        self.assertEqual(rep["exit"], 1)

    def test_run_clean_exit0(self):
        rep = rx.run([{"name": "a", "wifi_driver": "mt76",
                       "dropbear": False}])
        self.assertEqual(rep["exit"], 0)
        self.assertEqual(rep["verdict"],
                         "NO EXPOSURE FOUND ON SUPPLIED FIELDS")

    def test_run_unknown_not_clean(self):
        rep = rx.run([{"name": "a"}])
        self.assertEqual(rep["verdict"], "UNKNOWN")
        self.assertEqual(rep["exit"], 0)

    def test_header_states_library_rule(self):
        self.assertIn("libtomcrypt", rx.HEADER)
        self.assertIn("version string", rx.HEADER)

    def test_docstring_carries_sources(self):
        self.assertIn("oss-security", rx.__doc__)
        self.assertIn("CVE-2026-146431", rx.__doc__)
        self.assertIn("Lukas Gerlach", rx.__doc__)


class TestCli(unittest.TestCase):
    def test_cli_sample(self):
        out = subprocess.run(
            [sys.executable, SCRIPT, "--inventory",
             os.path.join(HERE, "samples", "mixed-fleet.json")],
            capture_output=True, text=True)
        self.assertEqual(out.returncode, 1)
        self.assertIn("STILL EXPOSED", out.stdout)

    def test_cli_json(self):
        out = subprocess.run(
            [sys.executable, SCRIPT, "--json", "--inventory",
             os.path.join(HERE, "samples", "mixed-fleet.json")],
            capture_output=True, text=True)
        rep = json.loads(out.stdout)
        self.assertEqual(rep["counts"]["EXPOSED"], 1)
        self.assertEqual(rep["counts"]["STILL EXPOSED"], 1)

    def test_cli_missing_exit2(self):
        out = subprocess.run(
            [sys.executable, SCRIPT, "--inventory", "/nope.json"],
            capture_output=True, text=True)
        self.assertEqual(out.returncode, 2)


class TestGuards(unittest.TestCase):
    def test_no_network_or_subprocess_capability(self):
        with open(SCRIPT) as fh:
            src = fh.read()
        for banned in ("import socket", "import urllib", "import http",
                       "import subprocess", "import requests",
                       "os.system"):
            self.assertNotIn(banned, src)


if __name__ == "__main__":
    unittest.main()
