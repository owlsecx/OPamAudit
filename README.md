# 🦉 OPamAudit

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0c10?style=flat-square"/>
  <img src="https://img.shields.io/badge/Category-OCore-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-Source_by_2027-red?style=flat-square"/>
  <img src="https://img.shields.io/badge/Part%20of-OwlSec%20Toolkit-7b5ea7?style=flat-square"/>
  <img src="https://img.shields.io/badge/Version-1.0.0-cyan?style=flat-square"/>
</p>

> **OPamAudit** — Offline Linux PAM Auditor

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

OPamAudit is an offline, read-only Linux PAM configuration auditor. It parses pam.d/pam.conf stacks, resolves includes, simulates fail-open auth bypass, and audits companion files (pwquality, faillock, login.defs, sssd, ldap). Findings map to CIS Linux and NIST SP 800-53 with CWE/MITRE mapping and multi-format export.

---

## ✨ Features

- Tolerant pam.d / pam.conf parser with continuations, optional types, bracketed controls, and include/substack resolution
- PAM state-machine simulator proving fail-open / authentication-bypass stacks
- 65+ rules: nullok, pam_permit/deny placement, weak hashing, faillock/tally2, pwquality/cracklib, pwhistory, pam_env, pam_exec
- Companion parsers for login.defs, pwquality.conf, faillock.conf, pwhistory, securetty, sssd, nslcd, ldap.conf
- Offline `--root` mode for collected filesystem trees; CIS & NIST mapping per finding
- Score/grade, TXT/MD/JSON/CSV/SARIF export, `--demo` self-test, and CI fail-on gates

---

## ⚙️ Requirements

- **Linux**
- **No Python installation needed** — runs as a standalone executable

---

## 🚀 Usage

```bash
./OPamAudit --scan
./OPamAudit --root ./fs --service sshd --simulate sshd --json -o pam.json
./OPamAudit --demo --fail-on high
./OPamAudit --help
```

---

## 📦 Part of OwlSec Toolkit

This tool is part of the **OwlSec** suite — a collection of 275+ security and privacy tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Owlsec LLC. All rights reserved — source will be published by 1 January 2027.

*Tools are distributed as pre-built executables until their source is published, by 1 January 2027 at the latest.*

---

## 🔍 Verification & Transparency

This tool is a pre-built executable until its source is published. These files let you see exactly what is inside it,
without the source:

- [`SBOM.cdx.json`](SBOM.cdx.json) — CycloneDX inventory: SHA-256 of this
  binary, bundled CPython version, and every bundled library with its exact
  version and license. Feed it to Grype, Trivy or Dependency-Track to audit
  our dependencies for CVEs yourself.
- [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) — the full license text
  of every third-party component, extracted from this binary.

**No telemetry, no analytics, no licence check-in.** This tool does not phone
home. Verify that claim yourself:

```bash
sudo strace -f -e trace=network ./OPamAudit --help   # watch every network call
firejail --net=none ./OPamAudit --help               # deny the network entirely
```

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)
