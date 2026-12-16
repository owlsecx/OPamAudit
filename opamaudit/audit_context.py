from __future__ import annotations

from typing import Any, Dict, List, Optional

from .config import CONFIG
from .finding_model import finding
from .pam_parser import PamLine
from .tree_model import PamTree, Resolved, resolve_service

# ═══════════════════════════════════════════════════════════════
# Audit context
# ═══════════════════════════════════════════════════════════════


class Audit:
    """Collects findings and facts while analysers run."""

    def __init__(self, tree: PamTree, cfg: Optional[Dict[str, Any]] = None) -> None:
        self.tree = tree
        self.cfg = dict(CONFIG)
        if cfg:
            self.cfg.update(cfg)
        self.findings: List[Dict[str, Any]] = []
        self.passes: List[Dict[str, Any]] = []
        self.resolved: Dict[str, Resolved] = {}
        self.facts: Dict[str, Any] = {}
        self.sim: Dict[str, Dict[str, str]] = {}
        self._index: Dict[str, Dict[str, Any]] = {}

    def add(self, rid: str, service: str = "", file: str = "", line: int = 0,
            evidence: str = "", detail: str = "", severity: Optional[str] = None) -> None:
        # line-level findings in shared files (common-*) are reported once with every service
        key = "|".join([rid, file, str(line), evidence[:80]]) if line else \
              "|".join([rid, service, file, evidence[:80]])
        if key in self._index:
            f = self._index[key]
            svcs = [x for x in f["service"].split(", ") if x]
            if service and service not in svcs:
                svcs.append(service)
                f["service"] = ", ".join(svcs)
            return
        f = finding(rid, service, file, line, evidence, detail, severity)
        self._index[key] = f
        self.findings.append(f)

    def add_pl(self, rid: str, service: str, pl: PamLine, detail: str = "",
               severity: Optional[str] = None) -> None:
        self.add(rid, service, pl.file, pl.lineno, pl.raw, detail, severity)

    def passed(self, check: str, scope: str = "") -> None:
        self.passes.append({"check": check, "scope": scope})

    def resolve(self, service: str) -> Resolved:
        if service not in self.resolved:
            self.resolved[service] = resolve_service(self.tree, service)
        return self.resolved[service]
