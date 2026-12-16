from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional
import fnmatch
import os
import time

from .identity_constants import __version__
from .analysers_companion import analyze_env, analyze_faillock, analyze_ldap_clients, analyze_login_defs, analyze_pwhistory, analyze_pwquality, analyze_securetty, analyze_sssd
from .analysers_fs import analyze_module_presence, analyze_permissions, analyze_unix_chkpwd
from .analysers_pam import audit_service, check_other, check_parse_errors
from .audit_context import Audit
from .colour_design_system import C, color
from .companion_parsers import parse_kv_conf
from .pam_parser import PAM_TYPES, read_text_safe
from .severity_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .tree_model import PamTree
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# Orchestrator + scoring
# ═══════════════════════════════════════════════════════════════


_ALL_PARTS = ("pam", "login-defs", "pwquality", "faillock", "pwhistory", "securetty",
              "ldap", "sssd", "env", "perms", "chkpwd", "modules")

def _letter(score: float) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (65, "C"), (50, "D"), (35, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return color(g, _GRADE_COLOR.get(g, C.WHITE))

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    for f in findings:
        # diminishing penalty for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += _SEV_PENALTY.get(f["severity"], 0) / (1 + n)
    score = max(0.0, 100.0 - pen)
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    g = _letter(score)
    if crit and g in ("A+", "A", "B", "C", "D"):
        g = "E"
    elif high >= 3 and g in ("A+", "A", "B"):
        g = "C"
    return {"score": round(score, 1), "grade": g}

def run_audit(root: str = "/", services: Optional[List[str]] = None,
              parts: Optional[List[str]] = None, cfg: Optional[Dict[str, Any]] = None,
              progress: Optional[Callable[[int, int, str], None]] = None) -> Dict[str, Any]:
    """Run the full audit. Never raises for configuration problems."""
    t0 = time.time()
    tree = PamTree(root)
    try:
        tree.load()
    except Exception as e:  # defensive — tolerate anything
        tree.read_errors.append(f"load failed: {e}")
    a = Audit(tree, cfg)
    parts_set = set(parts or _ALL_PARTS)
    all_svcs = tree.services()
    if services:
        wanted = []
        for s in services:
            s = os.path.basename(s.strip())
            if any(ch in s for ch in "*?["):
                wanted.extend(x for x in all_svcs if fnmatch.fnmatch(x, s))
            elif s:
                wanted.append(s)
        svcs = sorted(set(wanted))
    else:
        svcs = all_svcs
    missing = [s for s in svcs if tree.lines_for(s) is None]
    svcs = [s for s in svcs if s not in missing]

    # companions that feed facts first (login.defs → hash fallback, pwhistory/pwquality → enforce_for_root)
    det: Dict[str, Any] = {}
    if "login-defs" in parts_set or "pam" in parts_set:
        det["login_defs"] = analyze_login_defs(a) if "login-defs" in parts_set else {}
        if "login-defs" not in parts_set:
            txt = read_text_safe(tree.p("/etc/login.defs"))
            if txt:
                a.facts["encrypt_method"] = parse_kv_conf(txt, " ").get("ENCRYPT_METHOD", ("", 0))[0]
    if "pwhistory" in parts_set:
        det["pwhistory"] = analyze_pwhistory(a)
    if "pam" in parts_set:
        pwq_txt = read_text_safe(tree.p("/etc/security/pwquality.conf")) or ""
        a.facts["pwq_enforce_root"] = "enforce_for_root" in parse_kv_conf(pwq_txt)
        check_parse_errors(a)
        for i, s in enumerate(svcs, 1):
            if progress:
                progress(i, len(svcs), s)
            try:
                audit_service(a, s)
            except Exception as e:
                a.add("PAM-084", s, "/etc/pam.d/" + s, 0, f"internal analyser error: {e}",
                      severity="info")
        if not services or "other" in svcs:
            check_other(a)
    else:
        for s in svcs:
            a.resolve(s)
    if "pwquality" in parts_set:
        det["pwquality"] = analyze_pwquality(a)
    if "faillock" in parts_set:
        det["faillock"] = analyze_faillock(a)
    if "securetty" in parts_set:
        analyze_securetty(a)
    if "ldap" in parts_set:
        analyze_ldap_clients(a)
    if "sssd" in parts_set:
        analyze_sssd(a)
    if "env" in parts_set:
        analyze_env(a)
    if "perms" in parts_set and a.cfg.get("check_perms", True):
        analyze_permissions(a)
    if "chkpwd" in parts_set:
        analyze_unix_chkpwd(a)
    if "modules" in parts_set and a.cfg.get("check_modules", True):
        analyze_module_presence(a)

    a.findings.sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"], f["file"], f["line"]))
    counts = {s: 0 for s in SEVERITIES}
    for f in a.findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    svc_summary: Dict[str, Any] = {}
    for s, r in a.resolved.items():
        svc_summary[s] = {
            "modules": {t: [x.module for x in r.flat(t)] for t in PAM_TYPES},
            "includes": sorted(r.included),
            "simulation": a.sim.get(s, {}),
            "findings": sum(1 for f in a.findings if s in f["service"].split(", ")),
        }
    facts = {k: (sorted(v) if isinstance(v, set) else v) for k, v in a.facts.items()}
    rep = {
        "tool": "OPamAudit", "version": __version__, "generated": stamp(),
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "root": str(tree.root), "live": tree.is_live, "pamd_present": tree.pamd.is_dir(),
        "legacy_pam_conf": bool(tree.legacy), "services": svc_summary,
        "missing_services": missing, "read_errors": tree.read_errors,
        "findings": a.findings, "passes": a.passes, "counts": counts,
        "details": det, "facts": facts, "parts": sorted(parts_set),
        "elapsed": round(time.time() - t0, 3),
    }
    rep.update(compute_score(a.findings))
    rep["_resolved"] = a.resolved
    return rep

def filter_findings(rep: Dict[str, Any], min_sev: str) -> List[Dict[str, Any]]:
    return [f for f in rep["findings"] if sev_at_least(f["severity"], min_sev)]
