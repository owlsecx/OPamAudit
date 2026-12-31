# OPamAudit — Offline Linux PAM Auditor
# Read-only auditor for Linux PAM: parses /etc/pam.d stacks (with an include
# resolver and a PAM state-machine simulator), plus companion configs
# pwquality.conf, faillock.conf and login.defs. Audits the PAM stacks, companion
# files and filesystem (module/helper permissions and presence), maps findings to
# CWE / MITRE ATT&CK / CIS / NIST SP 800-53, simulates auth/account/password/session
# outcomes, scores A+…F and generates remediation. Collected-tree (--root) mode and
# per-service selection; exports TXT/MD/JSON/CSV/SARIF. Interactive menu plus a
# non-interactive CLI with --demo self-test and CI gates. Strictly read-only.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
