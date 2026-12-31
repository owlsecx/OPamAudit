from __future__ import annotations

from typing import Dict, List, Optional

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# Severity model
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]
_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SEV_PENALTY: Dict[str, int] = {
    "critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0, "pass": 0,
}
_SEV_COLOR: Dict[str, str] = {
    "critical": C.BG_RED + C.WHITE + C.BOLD, "high": C.RED + C.BOLD, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}
_SEV_ICON: Dict[str, str] = {
    "critical": "[☠]", "high": "[✘]", "medium": "[!]", "low": "[~]", "info": "[i]", "pass": "[✔]",
}
_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning", "low": "note",
    "info": "note", "pass": "none",
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)

def normalize_sev(s: Optional[str], default: str = "info") -> str:
    s = (s or "").strip().lower()
    aliases = {"crit": "critical", "hi": "high", "med": "medium", "moderate": "medium",
               "lo": "low", "informational": "info", "none": "pass"}
    s = aliases.get(s, s)
    return s if s in _SEV_RANK else default
