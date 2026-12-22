<h1 align="center">🦉 OPamAudit</h1>

<p align="center"><b>Offline Linux PAM Auditor</b><br/>
Parse · Resolve · Simulate · Audit · Map · Remediate — pam.d · pwquality · faillock · login.defs · SARIF</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-Audit-0a0a0a?style=flat-square&labelColor=b30000" alt="Category Audit"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OPamAudit/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Strictly read-only — OPamAudit never edits PAM config. Audit only systems you own or are authorised to assess. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · standard library only — no dependencies.

OPamAudit is an **offline, read-only** security auditor for Linux **PAM**. It
parses the `/etc/pam.d` stacks with a proper **include resolver** and a **PAM
state-machine simulator** that mirrors how `pam` evaluates
`auth` / `account` / `password` / `session` with `sufficient` / `required` /
`requisite` / jumps, then audits them alongside companion configs
**pwquality.conf**, **faillock.conf** and **login.defs**, plus the **filesystem**
(module and helper permissions and presence). Findings map to **CWE / MITRE
ATT&CK / CIS / NIST SP 800-53**, are scored and graded **A+…F** with remediation,
and export to **TXT / MD / JSON / CSV / SARIF 2.1.0**. It supports collected-tree
(`--root`) mode and per-service selection.

## 💭 Why I built this

PAM is the gate every login goes through, and its stacks are notoriously subtle:
a `nullok` in the wrong place, a `sufficient pam_unix` that short-circuits a later
`required`, a missing `faillock`, or a weak `pwquality` minlen can quietly undo
your whole auth policy — and `include`/`substack` directives make it hard to see
the effective order. I wanted one dependency-free, read-only tool that resolves
the includes, *simulates* the control flow, checks the companion files, and
produces CI-friendly SARIF with CWE/ATT&CK/CIS/NIST context.

## ✨ Features

- `/etc/pam.d` parser with **include/substack resolver** and a **state-machine simulator**
- Companion configs — **pwquality.conf**, **faillock.conf**, **login.defs**
- Filesystem analysers — module/helper **permissions** and **presence**
- Rule catalogue mapped to **CWE / MITRE ATT&CK / CIS / NIST SP 800-53**
- Weighted **A+…F** score with **remediation** guidance
- Collected-tree (`--root`) mode and per-`--service` selection
- Export **TXT / MD / JSON / CSV / SARIF**; `--fail-on` / `--min-severity` CI gates
- `--demo` self-test; interactive menu TUI and a non-interactive CLI

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OPamAudit.git
cd OPamAudit
pip install .        # stdlib only, no dependencies
# or: python3 -m opamaudit
```

## 🚀 Usage

```bash
OPamAudit                                       # interactive menu
OPamAudit --scan                                # audit the live system (read-only)
OPamAudit --root /cases/host01 --scan           # audit a collected tree
OPamAudit --service sshd --service su           # selected services only
OPamAudit --scan --sarif -o opamaudit.sarif --fail-on high
OPamAudit --list-rules --format md
OPamAudit --explain DEF-001
OPamAudit --demo                                # self-test
```

## 🗂️ Project layout

A Python package (`opamaudit/`): `identity_constants`, `colour_design_system`,
`ui_primitives`, `config`, `severity_model`, `rule_catalogue`, `finding_model`,
`pam_parser`, `tree_model`, `simulator`, `companion_parsers`, `audit_context`,
the analysers (`analysers_pam`, `analysers_companion`, `analysers_fs`),
`orchestration`, `rendering`, `exports`, `save_clipboard`, `demo_selftest`,
`interactive_modules`, `cli_non_interactive` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OPamAudit/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
