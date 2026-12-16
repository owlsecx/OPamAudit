from __future__ import annotations

from typing import Any, Dict, Optional

from .rule_catalogue import rule_for
from .severity_model import normalize_sev

# ═══════════════════════════════════════════════════════════════
# Finding model
# ═══════════════════════════════════════════════════════════════


def finding(rid: str, service: str = "", file: str = "", line: int = 0,
            evidence: str = "", detail: str = "", severity: Optional[str] = None) -> Dict[str, Any]:
    r = rule_for(rid)
    sev = normalize_sev(severity or r["severity"])
    why = r["why"]
    if detail:
        why = detail + " " + why
    return {
        "rule": rid, "severity": sev, "category": r["category"], "title": r["title"],
        "service": service, "file": file, "line": int(line or 0),
        "evidence": evidence.strip()[:300], "detail": why.strip(), "fix": r["fix"],
        "cwe": r["cwe"], "mitre": r["mitre"], "cis": r["cis"], "nist": r["nist"],
    }
