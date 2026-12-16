from __future__ import annotations

from typing import List, Optional, Set

from .pam_parser import CREDENTIAL_MODULES, PamLine, SCRIPT_MODULES, _SIMPLE_MAP

# ═══════════════════════════════════════════════════════════════
# PAM state-machine simulator
# ═══════════════════════════════════════════════════════════════


_GATE_MODULES: Set[str] = {"pam_nologin", "pam_securetty", "pam_access", "pam_time",
                            "pam_shells", "pam_listfile", "pam_usertype"}

def _sim_result(pl: PamLine, ptype: str, scenario: str) -> str:
    """Return the PAM result code a module would produce under a scenario."""
    m = pl.module
    if m == "pam_permit":
        return "success"
    if m == "pam_deny":
        return "auth_err" if ptype == "auth" else "perm_denied"
    if m == "pam_faillock":
        if pl.has("authfail"):
            return "auth_err"
        return "success"
    if m == "pam_succeed_if":
        # conservative: condition not met for an attacker unless 'sufficient'-style
        return "auth_err" if pl.is_success_shortcut() else "success"
    if m == "pam_wheel" and pl.has("trust"):
        return "ignore" if scenario == "nonwheel" else "success"
    if m in _GATE_MODULES:
        return "success"       # gates pass for an ordinary user (no /etc/nologin, allowed tty)
    if m in CREDENTIAL_MODULES:
        if m == "pam_unix" and ptype == "account":
            return "acct_expired"
        return "auth_err" if ptype == "auth" else "perm_denied"
    if m in SCRIPT_MODULES or m == "pam_exec":
        return "ignore"
    return "success"

def simulate_stack(lines: List[PamLine], ptype: str, scenario: str = "badpass",
                   trace: Optional[List[str]] = None) -> str:
    """Evaluate a PAM stack per pam.conf(5) semantics. Returns 'PASS' or 'FAIL'."""
    status: Optional[str] = None       # None | "ok" | "fail"
    i = 0
    n = len(lines)
    steps = 0
    while i < n and steps < 500:
        steps += 1
        pl = lines[i]
        if pl.control == "substack":
            sub = simulate_stack(pl.children, ptype, scenario, trace)
            res = "success" if sub == "PASS" else "auth_err"
            act = _SIMPLE_MAP["required"]["success" if res == "success" else "default"]
            if pl.cmap:
                act = pl.action_for(res)
        else:
            res = _sim_result(pl, ptype, scenario)
            act = pl.action_for(res)
        if trace is not None:
            trace.append(f"{pl.module or pl.target:<22} {pl.control_str():<30} → {res:<13} ⇒ {act}")
        if act == "ignore":
            pass
        elif act == "ok":
            if status is None:
                status = "ok" if res == "success" else "fail"
        elif act == "bad":
            if status != "fail":
                status = "fail"
        elif act == "die":
            if trace is not None:
                trace.append("  stack terminated (die)")
            return "FAIL"
        elif act == "done":
            if status is None:
                status = "ok" if res == "success" else "fail"
            if trace is not None:
                trace.append("  stack terminated (done)")
            return "PASS" if status == "ok" else "FAIL"
        elif act == "reset":
            status = None
        elif act.isdigit():
            if status is None and res == "success":
                pass
            i += int(act) + 1
            continue
        i += 1
    if trace is not None:
        trace.append("  end of stack → " + ("PASS" if status == "ok" else "FAIL"))
    return "PASS" if status == "ok" else "FAIL"
