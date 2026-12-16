from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .pam_parser import read_text_safe
from .tree_model import PamTree

# ═══════════════════════════════════════════════════════════════
# Companion config parsers
# ═══════════════════════════════════════════════════════════════


def parse_kv_conf(text: str, sep: str = "=") -> Dict[str, Tuple[str, int]]:
    """Parse 'key = value' (sep='=') or 'KEY value' (sep=' ') files. Last value wins."""
    out: Dict[str, Tuple[str, int]] = {}
    for i, raw in enumerate(text.splitlines(), 1):
        ln = raw.strip()
        if not ln or ln.startswith(("#", ";")):
            continue
        if sep == "=":
            if "=" in ln:
                k, v = ln.split("=", 1)
            else:
                k, v = ln, ""          # bare flag (enforce_for_root, even_deny_root)
        else:
            parts = ln.split(None, 1)
            k = parts[0]
            v = parts[1] if len(parts) > 1 else ""
        v = v.split("#", 1)[0].strip().strip('"').strip("'")
        out[k.strip()] = (v, i)
    return out

def parse_ini(text: str) -> Dict[str, Dict[str, Tuple[str, int]]]:
    """Tolerant INI parser (sssd.conf) — keeps line numbers, lower-cased keys."""
    out: Dict[str, Dict[str, Tuple[str, int]]] = {}
    cur = ""
    out[cur] = {}
    for i, raw in enumerate(text.splitlines(), 1):
        ln = raw.strip()
        if not ln or ln.startswith(("#", ";")):
            continue
        if ln.startswith("[") and ln.endswith("]"):
            cur = ln[1:-1].strip().lower()
            out.setdefault(cur, {})
            continue
        if "=" in ln:
            k, v = ln.split("=", 1)
            out.setdefault(cur, {})[k.strip().lower()] = (v.strip(), i)
    return out

def _to_int(v: Any, default: Optional[int] = None) -> Optional[int]:
    try:
        return int(str(v).strip(), 0)
    except (ValueError, TypeError):
        try:
            return int(str(v).strip())
        except (ValueError, TypeError):
            return default

def load_conf_with_dropins(tree: PamTree, main: str, dropin_dir: str) -> Tuple[Dict[str, Tuple[str, int]], List[str]]:
    """Merge a key=value conf with its *.conf drop-ins (drop-ins override)."""
    merged: Dict[str, Tuple[str, int]] = {}
    files: List[str] = []
    txt = read_text_safe(tree.p(main))
    if txt is not None:
        merged.update(parse_kv_conf(txt))
        files.append(main)
    d = tree.p(dropin_dir)
    if d.is_dir():
        try:
            for f in sorted(d.glob("*.conf")):
                t = read_text_safe(f)
                if t is None:
                    continue
                merged.update(parse_kv_conf(t))
                files.append(tree.rel(f))
        except OSError:
            pass
    return merged, files
