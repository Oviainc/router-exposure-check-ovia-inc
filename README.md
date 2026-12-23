# Router Exposure Check, an OVIA original

Check routers and embedded devices against the MediaTek mt_wifi Wi-Fi bypasses and Dropbear CVE-2026-146431, from a device inventory, with no probing.

Sample output, on the bundled mixed fleet sample (first device, trimmed):

```text
home-router (GL.iNet GL-MT6000) -> EXPOSED
   - MediaTek: EXPOSED -- proprietary mt_wifi driver: WPA2/WPA3 auth bypass, WPA3 key recovery, frame injection and pre-auth DoS; fixes for the core issues are absent from the shipped firmware examined. Remedy on the record: OpenWrt on the open mt76 driver.
   - Dropbear: EXPOSED -- Dropbear 2024.86 predates the 2026.95 fix; ECDSA host keys in use
```

Run it: `python3 router_exposure_check.py --inventory samples/mixed-fleet.json`

## OVIA Inc Studio Lab

OVIA is a studio and a lab that designs, builds and runs technology for anyone, in any domain: systems that answer, learn, create, immerse, secure and last, all of it managed end to end.

This repository carries the router and embedded-device exposure checker, built by OVIA from the CVE watch: one sweep over an operator-supplied device inventory covering two December 2026 disclosures, the MediaTek mt_wifi authentication bypasses and Dropbear CVE-2026-146431. The checker never probes a device; verdicts come from the brand, model, firmware, driver, version and library fields the operator supplies.

This checker is the free front door. Licensed estate coverage, with updated builds and triage across a full estate, is the paid layer behind it.

## Story

On December 12, 2026 the MediaTek mt_wifi flaws were disclosed without coordination on oss-security: WPA2 and WPA3 authentication bypasses, passive WPA3 session key recovery, unauthenticated frame injection and pre-auth denial of service in the proprietary AP driver shipped in stock firmware. In the same month, Dropbear CVE-2026-146431 put ECDSA host keys at risk through nonce timing leakage in libtomcrypt, with builds linking an unpatched system library staying vulnerable under a patched version number. The checker was built in December 2026 to answer exposure for both from inventory facts alone, testing the linked library state rather than the version string. UNKNOWN never counts as a pass.

# Router and Embedded-Device Exposure Check

Copyright (c) 2026 OVIA. All rights reserved.
Developed and owned by OVIA. OVIA retains all licensing rights.

One sweep over an operator-supplied device inventory covering two December 2026 disclosures. The tool never probes a device; verdicts come from brand, model, firmware, driver, version and library fields the operator supplies.

## Run

```
python3 router_exposure_check.py --inventory devices.json
python3 router_exposure_check.py --inventory devices.csv --json
```

Exit codes: 1 when any device verdict is EXPOSED or STILL EXPOSED, 0 otherwise, 2 on usage or read errors.

## Part (a) — MediaTek mt_wifi

Disclosed without coordination on oss-security, Dec 12, 2026 (Mohammed al-Ramadany): WPA2/WPA3 authentication bypass by two paths, passive WPA3 session key recovery (a 32-bit LFSR; searching all states takes about 10 seconds and yields the PMK of a captured WPA3 login), unauthenticated frame injection, PMF bypasses, and pre-auth denial of service. mt_wifi is MediaTek's proprietary AP driver in stock firmware from GL.iNet, ASUS, Xiaomi, TP-Link, Cudy and others; the open mt76 driver is a different codebase. In the firmware images the researcher examined, none fixes the core issues, and the remedy printed in the disclosure is OpenWrt on mt76 rather than waiting for vendor firmware.

Verdicts: **EXPOSED** (mt_wifi), **NOT AFFECTED VIA THIS DRIVER** (mt76), **UNKNOWN** (driver unrecorded or outside the pair).

## Part (b) — Dropbear CVE-2026-146431

ECDSA signing in libtomcrypt leaks nonce timing over the network; enough collected signatures recover the private key (about 1,300 to 2,000 connections on a 32-bit device with a P-256 host key, per the Dropbear CHANGES table). CVSS 8.7 by the vector quoted on Ubuntu's tracker; NVD carried no score of its own at check time. Affected: Dropbear 2013.62 through 2026.94 signing with ECDSA keys; Ed25519 and RSA are not affected. Fixed in 2026.95, with the majority of the fix inside libtomcrypt — builds linking an unpatched system libtomcrypt stay vulnerable under a patched version number, so the checker tests the linked library state, never the version string alone.

Verdicts: **EXPOSED** (pre-2026.95 with ECDSA in play), **STILL EXPOSED** (2026.95+ on an unpatched system libtomcrypt), **PATCHED** (bundled fixed library), **PATCHED-PER-DISTRO** (system library recorded patched), **NOT AFFECTED VIA THIS PATH** (no ECDSA keys), **NOT PRESENT**, **UNKNOWN** (linkage or version unrecorded — never a pass).

## Limits

Verdicts cover the devices and fields supplied. The mt_wifi fix-absence claim is scoped to the firmware images the researcher examined. No exploitation of CVE-2026-146431 is known on the CVE record.

## The checker fleet

Twelve single-purpose checkers, each one free to run and read, each one the front door of a managed OVIA review:

- [agent-skill-vet](https://github.com/Oviainc/agent-skill-vet-ovia-inc): vet an agent skill before install, without running it.
- [java4shell-check](https://github.com/Oviainc/java4shell-check-ovia-inc): find Log4Shell exposure in Java estates.
- [sam-mcp-check](https://github.com/Oviainc/sam-mcp-check-ovia-inc): check an MCP server configuration before it is trusted.
- [fuxa-check](https://github.com/Oviainc/fuxa-check-ovia-inc): check a FUXA SCADA deployment for exposed surfaces.
- [gt13-checkpoint-check](https://github.com/Oviainc/gt13-checkpoint-check-ovia-inc): check Check Point gateway posture.
- [nfs2root-check](https://github.com/Oviainc/nfs2root-check-ovia-inc): find NFS exports that hand out root.
- [checkout-skimmer-scan](https://github.com/Oviainc/checkout-skimmer-scan-ovia-inc): scan a checkout page for skimmer injections.
- [cicd-posture-check](https://github.com/Oviainc/cicd-posture-check-ovia-inc): check CI/CD pipeline posture.
- [pqc-inventory-check](https://github.com/Oviainc/pqc-inventory-check-ovia-inc): inventory cryptography for the post-quantum move.
- [router-exposure-check](https://github.com/Oviainc/router-exposure-check-ovia-inc): check router exposure from the outside.
- [netscaler-check](https://github.com/Oviainc/netscaler-check-ovia-inc): check NetScaler posture against current advisories.
- [estate-posture-check](https://github.com/Oviainc/estate-posture-check-ovia-inc): score a whole estate security posture from an operator-supplied inventory.

## Licensing

Licensing: Free to run and read. Anyone may download, run and read this checker, including inside a company, at no charge. Redistribution, resale, hosting as a service, and embedding in a paid product need a written OVIA licence. Licensed estate coverage, updated builds and triage across a full estate are paid. Copyright OVIA. All other rights reserved.
