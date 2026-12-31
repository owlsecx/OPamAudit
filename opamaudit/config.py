from __future__ import annotations

from pathlib import Path
from typing import Any, Dict
import json

from .colour_design_system import set_no_color
from .ui_primitives import err

# ═══════════════════════════════════════════════════════════════
# Configuration
# ═══════════════════════════════════════════════════════════════


_APP_DIR     = Path.home() / "OPamAudit"
_CONFIG_FILE = _APP_DIR / "config.json"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "accept_file":      "",
    "root":              "/",
    "min_severity":      "info",
    "min_password_len":  14,
    "faillock_deny_max": 5,
    "unlock_time_min":   900,
    "remember_min":      5,
    "pass_max_days":     365,
    "sha_rounds_min":    5000,
    "check_modules":     True,
    "check_perms":       True,
    "simulate":          True,
    "show_pass":         False,
    "save_dir":          str(_APP_DIR),
    "clipboard":         True,
    "no_color":          False,
}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()
if CONFIG.get("no_color"):
    set_no_color(True)
