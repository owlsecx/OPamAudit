from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Tuple
import os
import shutil
import tempfile

from .orchestration import run_audit
from .rule_catalogue import rule_for
from .simulator import simulate_stack
from .tree_model import PamTree, resolve_service
from .ui_primitives import err, info, ok, print_header, warn

# ═══════════════════════════════════════════════════════════════
# Self-test (--demo)
# ═══════════════════════════════════════════════════════════════


_DEMO_FILES: Dict[str, str] = {
    "etc/pam.d/common-auth": """# hardened Debian-style common-auth
auth    required                        pam_faillock.so preauth
auth    [success=1 default=ignore]      pam_unix.so try_first_pass
auth    [default=die]                   pam_faillock.so authfail
auth    requisite                       pam_deny.so
auth    required                        pam_permit.so
auth    optional                        pam_cap.so
""",
    "etc/pam.d/common-account": """account [success=1 new_authtok_reqd=done default=ignore] pam_unix.so
account requisite                       pam_deny.so
account required                        pam_permit.so
account required                        pam_faillock.so
""",
    "etc/pam.d/common-password": """password requisite pam_pwquality.so retry=3
password requisite pam_pwhistory.so remember=24 enforce_for_root use_authtok
password [success=1 default=ignore] pam_unix.so obscure use_authtok try_first_pass yescrypt
password requisite pam_deny.so
password required  pam_permit.so
""",
    "etc/pam.d/common-session": """session [default=1]  pam_permit.so
session requisite    pam_deny.so
session required     pam_permit.so
session required     pam_unix.so
session required     pam_limits.so
""",
    "etc/pam.d/login": """# VULNERABLE: private auth stack, nullok, pam_permit fallthrough, no faillock
auth       requisite  pam_nologin.so
auth       sufficient pam_unix.so nullok \\
           try_first_pass
auth       required   pam_permit.so
auth       bogus-control
@include common-account
@include common-session
@include common-password
""",
    "etc/pam.d/sshd": """@include common-auth
account    required     pam_nologin.so
@include common-account
session    required     pam_env.so user_readenv=1 envfile=/etc/default/locale
@include common-session
@include common-password
""",
    "etc/pam.d/su": """auth       sufficient pam_rootok.so
@include common-auth
@include common-account
@include common-session
""",
    "etc/pam.d/vsftpd": """auth       sufficient pam_permit.so
auth       required   pam_unix.so
account    include    common-account
""",
    "etc/pam.d/passwd": "@include common-password\n",
    "etc/pam.d/other": """auth     required pam_warn.so
auth     required pam_deny.so
account  required pam_deny.so
password required pam_deny.so
session  required pam_deny.so
""",
    "etc/security/pwquality.conf": "minlen = 6\nminclass = 1\ndictcheck = 0\n",
    "etc/security/faillock.conf": "deny = 10\nunlock_time = 60\n",
    "etc/login.defs": "ENCRYPT_METHOD MD5\nPASS_MAX_DAYS 99999\nPASS_MIN_DAYS 0\nPASS_WARN_AGE 7\nUMASK 022\n",
}

# (rule, service-or-'' , file substring) that MUST be detected
_DEMO_EXPECT: List[Tuple[str, str, str]] = [
    ("PAM-001", "login", "login"),          # nullok
    ("PAM-004", "login", "login"),          # simulated bypass
    ("PAM-040", "login", "login"),          # missing faillock
    ("PAM-081", "login", "login"),          # skips common-auth
    ("PAM-005", "vsftpd", "vsftpd"),        # pam_permit sufficient in auth
    ("PAM-004", "vsftpd", "vsftpd"),
    ("PAM-050", "sshd", "sshd"),            # user_readenv
    ("PAM-070", "su", "su"),                # no pam_wheel
    ("PAM-025", "pwquality", "pwquality"),  # weak minlen
    ("PWQ-002", "pwquality", "pwquality"),
    ("PWQ-003", "pwquality", "pwquality"),
    ("PAM-043", "faillock", "faillock"),
    ("PAM-044", "faillock", "faillock"),
    ("DEF-001", "login.defs", "login.defs"),
    ("DEF-004", "login.defs", "login.defs"),
    ("PAM-084", "login", "login"),          # malformed line tolerated
]
# (rule, file substring) that must NOT fire — the hardened common-auth
_DEMO_FORBID: List[Tuple[str, str]] = [
    ("PAM-001", "common-auth"), ("PAM-004", "common-auth"), ("PAM-040", "common-auth"),
    ("PAM-005", "common-auth"), ("PAM-085", "other"), ("PAM-020", "common-password"),
    ("PAM-023", "common-password"), ("PAM-027", "common-password"),
]

def build_demo_tree(base: Path) -> None:
    for rel, content in _DEMO_FILES.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        os.chmod(p, 0o644)

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="opamaudit-demo-"))
    missed: List[str] = []
    wrong: List[str] = []
    try:
        build_demo_tree(tmp)
        if verbose:
            print_header("OPamAudit self-test (--demo)")
            info(f"Synthetic tree: {tmp}")
        rep = run_audit(str(tmp), cfg={"check_modules": True, "check_perms": True, "simulate": True})
        for rid, svc, fsub in _DEMO_EXPECT:
            hit = any(f["rule"] == rid and (svc in f["service"].split(", ") or fsub in f["file"])
                      for f in rep["findings"])
            if verbose:
                (ok if hit else err)(f"{rid:<8} {svc:<11} {rule_for(rid)['title']}")
            if not hit:
                missed.append(f"{rid}/{svc}")
        for rid, fsub in _DEMO_FORBID:
            bad = [f for f in rep["findings"] if f["rule"] == rid and fsub in f["file"]
                   and (rid != "PAM-004" or f["service"] == fsub)]
            if verbose:
                (err if bad else ok)(f"{rid:<8} not raised for hardened {fsub}")
            if bad:
                wrong.append(f"{rid}/{fsub}")
        res = resolve_service(rep["_resolved"]["sshd"].service and PamTree(str(tmp)), "sshd")
        ok_sim = simulate_stack(res.stacks["auth"], "auth") == "FAIL"
        if verbose:
            (ok if ok_sim else err)("sshd (via @include common-auth) fails closed in simulator")
        if not ok_sim:
            wrong.append("sim/sshd")
        if verbose:
            print()
            info(f"{len(rep['findings'])} findings, score {rep['score']} grade {rep['grade']}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if verbose:
        if tmp.exists():
            warn(f"Could not fully remove {tmp}")
        else:
            ok("Temporary tree removed.")
    if missed or wrong:
        if verbose:
            err("Self-test FAILED: missed=" + (", ".join(missed) or "-")
                + " unexpected=" + (", ".join(wrong) or "-"))
        return 3
    if verbose:
        ok(f"Self-test PASSED — {len(_DEMO_EXPECT)} detections, {len(_DEMO_FORBID) + 1} negative checks.")
    return 0
