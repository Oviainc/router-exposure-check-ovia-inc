#!/usr/bin/env python3
# Copyright (c) 2026 OVIA. All rights reserved.
# Free to run and read. Anyone may download, run and read this checker,
# including inside a company, at no charge. Redistribution, resale,
# hosting as a service, and embedding in a paid product need a written
# OVIA licence. Licensed estate coverage, updated builds and triage
# across a full estate are paid. Copyright OVIA. All other rights
# reserved.
"""Router and embedded-device exposure check (OVIA).

One sweep, two December 2026 disclosures, judged from an
operator-supplied device inventory (JSON or CSV). The tool never
probes a device.

(a) MediaTek mt_wifi driver. Disclosed without coordination on
oss-security, Dec 12, 2026 (Mohammed al-Ramadany): WPA2/WPA3
authentication bypass (two paths), passive WPA3 session key recovery
(a 32-bit LFSR whose full state search takes about 10 seconds and
yields the PMK of a captured WPA3 login), unauthenticated frame
injection, PMF bypasses, and pre-auth denial of service that reboots
the router. mt_wifi is MediaTek's proprietary AP driver, shipped in
stock firmware from GL.iNet, ASUS, Xiaomi, TP-Link, Cudy and others;
the open mt76 driver is a different codebase. In the firmware images
the researcher examined, none fixes issues 1, 2, 4, 7 or 8, and the
frame-injection fix in MediaTek's 7.6.7.3 source is in none of the
7.6.x firmware images examined. The printed remedy is OpenWrt on the
open mt76 driver, not waiting for vendor firmware. Tested by the
researcher on a GL.iNet GL-MT6000, firmware 4.11.4, mt_wifi 7.6.7.1.

(b) Dropbear SSH, CVE-2026-146431 (CVSS 8.7 by the vector quoted on
Ubuntu's tracker, AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N; NVD carried no
score of its own at check time). ECDSA signing in libtomcrypt leaks
nonce timing over the network: with enough collected signatures the
private key falls -- roughly 1,300 to 2,000 connections on a 32-bit
device with a P-256 host key, per the Dropbear CHANGES table credited
to the reporter, Lukas Gerlach. Affected: Dropbear 2013.62 through
2026.94 using ECDSA keys; Ed25519 and RSA signing take different code
and are not affected. Fixed in Dropbear 2026.95 (Dec 9, 2026) -- but
the majority of the fix is in libtomcrypt, and builds that link the
system libtomcrypt stay vulnerable until that library is patched.
Debian's 2026.95 package builds with bundled libraries disabled, so
a patched version number can still sign through a vulnerable library:
this checker tests the linked library state, never the version
string alone. Note also that 2026.95 changes dropbearkey's default
key type to ECDSA P-384, which widens ECDSA exposure on fresh keys.

Standing caveats: verdicts cover the devices and fields supplied.
An unrecorded driver or library state returns UNKNOWN, never a pass.
No exploitation of CVE-2026-146431 is known on the CVE record.
"""
import argparse
import csv
import io
import json
import sys

FIXED_DROPBEAR = (2026, 95)

HEADER = ("Router exposure check -- (a) MediaTek mt_wifi: WPA2/WPA3 "
          "auth bypass, WPA3 key recovery in about 10 seconds, "
          "pre-auth DoS; fixes absent from the shipped firmware "
          "examined (oss-security, Dec 12, 2026). (b) Dropbear "
          "CVE-2026-146431, CVSS 8.7: ECDSA timing leak; fixed in "
          "2026.95, mostly inside libtomcrypt -- the linked library "
          "decides, not the version string.")

CAVEAT = ("Standing caveat: verdicts cover the devices and fields "
          "supplied. Unrecorded driver, library or key fields return "
          "UNKNOWN, never a pass. The mt_wifi fix-absence claim is "
          "scoped to the firmware images the researcher examined.")


def parse_dropbear_version(text):
    if not text:
        return None
    t = str(text).strip().lower().replace("dropbear", "").strip()
    t = t.lstrip("v")
    parts = t.split(".")
    try:
        nums = tuple(int(p) for p in parts if p != "")
    except ValueError:
        return None
    return nums or None


def mediatek_state(device):
    driver = str(device.get("wifi_driver") or "").strip().lower()
    if driver == "mt_wifi":
        return ("EXPOSED", "proprietary mt_wifi driver: WPA2/WPA3 "
                "auth bypass, WPA3 key recovery, frame injection and "
                "pre-auth DoS; fixes for the core issues are absent "
                "from the shipped firmware examined. Remedy on the "
                "record: OpenWrt on the open mt76 driver.")
    if driver == "mt76":
        return ("NOT AFFECTED VIA THIS DRIVER",
                "open mt76 driver: a different codebase from mt_wifi")
    if driver:
        return ("UNKNOWN", "wifi driver recorded as %s: outside the "
                "mt_wifi / mt76 pair this check judges" % driver)
    return ("UNKNOWN", "no wifi driver recorded: MediaTek devices "
            "need the driver identified before a verdict")


def dropbear_state(device):
    present = device.get("dropbear")
    raw_version = device.get("dropbear_version")
    version = parse_dropbear_version(raw_version)
    if present is False:
        return ("NOT PRESENT", "no Dropbear recorded on the device")
    if version is None and not raw_version and not device.get("libtomcrypt"):
        return ("NOT PRESENT", "no Dropbear recorded on the device")
    if version is None:
        return ("UNKNOWN", "Dropbear recorded without a readable "
                "version")
    key_types = [str(k).strip().lower() for k in
                 (device.get("host_key_types") or [])]
    uses_ecdsa = any("ecdsa" in k or "nistp" in k for k in key_types)
    if key_types and not uses_ecdsa:
        return ("NOT AFFECTED VIA THIS PATH",
                "Dropbear %s signs with %s only: ECDSA signing is "
                "the affected code path"
                % (device.get("dropbear_version"),
                   ", ".join(key_types)))
    if not key_types:
        ecdsa_note = ("host key types unrecorded: verdict assumes "
                      "ECDSA may be in use; record the key types to "
                      "settle the line")
    else:
        ecdsa_note = "ECDSA host keys in use"
    if version < FIXED_DROPBEAR:
        return ("EXPOSED", "Dropbear %s predates the 2026.95 fix; %s"
                % (device.get("dropbear_version"), ecdsa_note))
    linkage = str(device.get("libtomcrypt") or "").strip().lower()
    if linkage in ("bundled-patched", "bundled", "bundled-fixed"):
        return ("PATCHED", "Dropbear %s with the bundled libtomcrypt "
                "that carries the fix; %s"
                % (device.get("dropbear_version"), ecdsa_note))
    if linkage in ("system-patched", "system-fixed"):
        return ("PATCHED-PER-DISTRO",
                "Dropbear %s links the system libtomcrypt, recorded "
                "as patched; %s"
                % (device.get("dropbear_version"), ecdsa_note))
    if linkage == "system":
        state = device.get("libtomcrypt_patched")
        if state is True:
            return ("PATCHED-PER-DISTRO",
                    "Dropbear %s links the system libtomcrypt, "
                    "flagged patched; %s"
                    % (device.get("dropbear_version"), ecdsa_note))
        if state is False:
            return ("STILL EXPOSED",
                    "Dropbear %s carries the fixed version number "
                    "but links an unpatched system libtomcrypt: the "
                    "fix lives in the library; %s"
                    % (device.get("dropbear_version"), ecdsa_note))
        return ("UNKNOWN",
                "Dropbear %s links the system libtomcrypt and its "
                "patch state is unrecorded: the version string "
                "cannot settle this CVE; %s"
                % (device.get("dropbear_version"), ecdsa_note))
    if linkage == "":
        return ("UNKNOWN", "Dropbear %s at or past the fix version, "
                "but the libtomcrypt linkage is unrecorded: bundled "
                "versus system decides the verdict; %s"
                % (device.get("dropbear_version"), ecdsa_note))
    return ("UNKNOWN", "libtomcrypt linkage recorded as %s: not a "
            "state this check judges" % linkage)


def check_device(device):
    name = device.get("name") or device.get("host") or "(unnamed)"
    brand_model = " ".join(x for x in [device.get("brand"),
                                       device.get("model")] if x)
    mt_state, mt_detail = mediatek_state(device)
    db_state, db_detail = dropbear_state(device)
    rank = {"EXPOSED": 5, "STILL EXPOSED": 5, "UNKNOWN": 3,
            "PATCHED-PER-DISTRO": 1, "PATCHED": 0,
            "NOT AFFECTED VIA THIS DRIVER": 0,
            "NOT AFFECTED VIA THIS PATH": 0, "NOT PRESENT": 0}
    worst = mt_state if rank[mt_state] >= rank[db_state] else db_state
    return {"name": name, "device": brand_model,
            "mediatek": {"verdict": mt_state, "detail": mt_detail},
            "dropbear": {"verdict": db_state, "detail": db_detail},
            "verdict": worst}


def load_inventory(path):
    with open(path, "r", encoding="utf-8") as fh:
        raw = fh.read()
    if path.endswith(".csv") or raw.lstrip().startswith("name,"):
        rows = list(csv.DictReader(io.StringIO(raw)))
        for r in rows:
            if r.get("host_key_types"):
                r["host_key_types"] = [k.strip() for k in
                                       r["host_key_types"].split(";")
                                       if k.strip()]
            if r.get("libtomcrypt_patched") is not None:
                v = str(r["libtomcrypt_patched"]).strip().lower()
                r["libtomcrypt_patched"] = (
                    True if v in ("true", "yes", "1") else
                    False if v in ("false", "no", "0") else None)
            if r.get("dropbear") is not None:
                v = str(r["dropbear"]).strip().lower()
                r["dropbear"] = (True if v in ("true", "yes", "1")
                                 else False if v in ("false", "no", "0")
                                 else None)
        return rows
    data = json.loads(raw)
    if isinstance(data, dict):
        return data.get("devices") or data.get("inventory") or []
    return data


def run(devices):
    results = [check_device(d) for d in devices]
    counts = {}
    for r in results:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    worst = "PATCHED"
    for state in ("EXPOSED", "STILL EXPOSED", "UNKNOWN", "PATCHED"):
        if counts.get(state):
            worst = state
            break
    if all(r["verdict"] in ("PATCHED", "PATCHED-PER-DISTRO",
                            "NOT AFFECTED VIA THIS DRIVER",
                            "NOT AFFECTED VIA THIS PATH", "NOT PRESENT")
           for r in results):
        worst = "NO EXPOSURE FOUND ON SUPPLIED FIELDS"
    return {"checker": "router-exposure-check", "header": HEADER,
            "devices": results, "counts": counts, "verdict": worst,
            "exit": 1 if worst in ("EXPOSED", "STILL EXPOSED") else 0,
            "caveat": CAVEAT}


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Router exposure check (MediaTek mt_wifi + "
                    "Dropbear CVE-2026-146431) from an operator-"
                    "supplied inventory (JSON or CSV).")
    ap.add_argument("--inventory", required=True)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    try:
        devices = load_inventory(args.inventory)
    except Exception as exc:
        print("Error: cannot read inventory: %s" % exc)
        return 2
    if not isinstance(devices, list) or not devices:
        print("Error: inventory holds no devices.")
        return 2
    report = run(devices)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(HEADER)
        print("=" * 60)
        for r in report["devices"]:
            print("%s (%s) -> %s" % (r["name"], r["device"] or "device",
                                     r["verdict"]))
            print("   - MediaTek: %s -- %s"
                  % (r["mediatek"]["verdict"], r["mediatek"]["detail"]))
            print("   - Dropbear: %s -- %s"
                  % (r["dropbear"]["verdict"], r["dropbear"]["detail"]))
        print("=" * 60)
        print("Summary: %d device(s) checked." % len(report["devices"]))
        for state, n in sorted(report["counts"].items()):
            print("  %s: %d" % (state, n))
        print("Overall: %s" % report["verdict"])
        print(CAVEAT)
    return report["exit"]


if __name__ == "__main__":
    sys.exit(main())
