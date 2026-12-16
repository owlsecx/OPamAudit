from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set
import os

from .pam_parser import PAM_TYPES, PamLine, parse_pam_text, read_text_safe

# ═══════════════════════════════════════════════════════════════
# Tree model + include resolver
# ═══════════════════════════════════════════════════════════════


class PamTree:
    """Read-only view of a (live or collected) filesystem root."""

    def __init__(self, root: str = "/") -> None:
        self.root = Path(root or "/").expanduser()
        self.pamd = self.p("/etc/pam.d")
        self.files: Dict[str, List[PamLine]] = {}
        self.legacy: Dict[str, List[PamLine]] = {}
        self.read_errors: List[str] = []
        self.loaded = False

    def p(self, abs_path: str) -> Path:
        return self.root / abs_path.lstrip("/")

    def rel(self, path: Path) -> str:
        try:
            return "/" + str(path.relative_to(self.root)).lstrip("/")
        except ValueError:
            return str(path)

    @property
    def is_live(self) -> bool:
        try:
            return self.root.resolve() == Path("/")
        except OSError:
            return False

    def load(self) -> None:
        self.files.clear()
        self.legacy.clear()
        if self.pamd.is_dir():
            try:
                entries = sorted(self.pamd.iterdir())
            except OSError as e:
                self.read_errors.append(f"{self.pamd}: {e}")
                entries = []
            for f in entries:
                if f.name.startswith(".") or f.name.endswith(("~", ".dpkg-old", ".dpkg-dist",
                                                              ".rpmsave", ".rpmnew", ".bak",
                                                              ".swp", ".orig")):
                    continue
                if not f.is_file():
                    continue
                txt = read_text_safe(f)
                if txt is None:
                    self.read_errors.append(f"cannot read {f}")
                    continue
                self.files[f.name] = parse_pam_text(txt, self.rel(f))
        conf = self.p("/etc/pam.conf")
        txt = read_text_safe(conf)
        if txt:
            for pl in parse_pam_text(txt, self.rel(conf), legacy=True):
                self.legacy.setdefault(pl.service or "?", []).append(pl)
        self.loaded = True

    def services(self) -> List[str]:
        if not self.loaded:
            self.load()
        names = set(self.files)
        if not self.files:
            names |= {s for s in self.legacy if s != "?"}
        return sorted(names)

    def lines_for(self, name: str) -> Optional[List[PamLine]]:
        if not self.loaded:
            self.load()
        if name in self.files:
            return self.files[name]
        if not self.files and name in self.legacy:
            return self.legacy[name]
        return None

    def has_common(self) -> bool:
        return any(n.startswith("common-") for n in self.files)

class Resolved:
    """Fully resolved stack of one service, grouped by management type."""

    def __init__(self, service: str) -> None:
        self.service = service
        self.stacks: Dict[str, List[PamLine]] = {t: [] for t in PAM_TYPES}
        self.problems: List[Dict[str, Any]] = []
        self.included: Set[str] = set()
        self.direct: Dict[str, int] = {t: 0 for t in PAM_TYPES}

    def flat(self, ptype: str) -> List[PamLine]:
        out: List[PamLine] = []
        def walk(lst: List[PamLine]) -> None:
            for x in lst:
                if x.control == "substack":
                    walk(x.children)
                else:
                    out.append(x)
        walk(self.stacks.get(ptype, []))
        return out

    def all_lines(self) -> List[PamLine]:
        out: List[PamLine] = []
        for t in PAM_TYPES:
            out.extend(self.flat(t))
        return out

    def modules(self, ptype: Optional[str] = None) -> List[str]:
        src = self.flat(ptype) if ptype else self.all_lines()
        return [x.module for x in src if x.module]

def _clone(pl: PamLine, via: List[str]) -> PamLine:
    c = PamLine(pl.file, pl.lineno, pl.raw)
    for attr in ("ptype", "silent", "control", "module", "module_path", "service",
                 "error", "target"):
        setattr(c, attr, getattr(pl, attr))
    c.cmap = dict(pl.cmap)
    c.args = list(pl.args)
    c.via = list(via)
    return c

def resolve_service(tree: PamTree, service: str, max_depth: int = 12) -> Resolved:
    res = Resolved(service)

    def expand(name: str, want: Optional[str], chain: List[str], depth: int) -> List[PamLine]:
        out: List[PamLine] = []
        src = tree.lines_for(name)
        if src is None:
            return out
        for pl in src:
            if pl.error and pl.control not in ("include", "substack", "@include"):
                continue
            if pl.control == "@include" or pl.control in ("include", "substack"):
                if want and pl.ptype not in ("*", want):
                    continue
                tgt = os.path.basename(pl.target) if pl.target else ""
                if not tgt:
                    continue
                if tgt in chain or depth >= max_depth:
                    res.problems.append({"rule": "PAM-083", "file": pl.file, "line": pl.lineno,
                                         "evidence": " → ".join(chain + [tgt])})
                    continue
                if tree.lines_for(tgt) is None:
                    res.problems.append({"rule": "PAM-082", "file": pl.file, "line": pl.lineno,
                                         "evidence": pl.raw})
                    continue
                res.included.add(tgt)
                sub_want = want if pl.ptype == "*" else pl.ptype
                kids = expand(tgt, sub_want, chain + [tgt], depth + 1)
                if pl.control == "substack":
                    holder = _clone(pl, chain)
                    holder.children = kids
                    out.append(holder)
                else:
                    out.extend(kids)
                continue
            if want and pl.ptype != want:
                continue
            out.append(_clone(pl, chain))
        return out

    for t in PAM_TYPES:
        res.stacks[t] = expand(service, t, [service], 0)
        src = tree.lines_for(service) or []
        res.direct[t] = sum(1 for x in src if x.ptype == t and x.module and not x.error)
    return res
