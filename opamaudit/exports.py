from __future__ import annotations

from .accepted import accepted_text
from .html_report import report_to_html
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple
import csv
import hashlib
import io
import json
import re
import textwrap

from .identity_constants import __version__, __website__
from .orchestration import filter_findings
from .rule_catalogue import rule_for
from .severity_model import _SARIF_LEVEL

# ═══════════════════════════════════════════════════════════════
# Exports — TXT / MD / JSON / CSV / SARIF
# ═══════════════════════════════════════════════════════════════


def _export_findings(rep: Dict[str, Any], min_sev: str) -> List[Dict[str, Any]]:
    return filter_findings(rep, min_sev)

def report_to_txt(rep: Dict[str, Any], min_sev: str = "info") -> str:
    out = io.StringIO()
    w = out.write
    w("OPamAudit v" + __version__ + " — Offline Linux PAM Configuration Audit\n")
    w("=" * 70 + "\n")
    w("Generated : " + rep["generated"] + "\n")
    w("Root      : " + rep["root"] + ("  (live)" if rep.get("live") else "") + "\n")
    w("Services  : " + str(len(rep["services"])) + "\n")
    w("Score     : " + str(rep["score"]) + "/100   Grade " + rep["grade"] + "\n")
    w("Counts    : " + ", ".join(k + "=" + str(v) for k, v in rep["counts"].items() if v) + "\n\n")
    w("SERVICES\n" + "-" * 70 + "\n")
    for s, d in sorted(rep["services"].items()):
        sim = d.get("simulation", {})
        w("  " + s.ljust(22) + " auth-sim=" + sim.get("auth", "-").ljust(5)
          + " includes=" + (",".join(d["includes"]) or "-") + "\n")
    items = _export_findings(rep, min_sev)
    w("\nFINDINGS (" + str(len(items)) + ")\n" + "-" * 70 + "\n")
    for i, f in enumerate(items, 1):
        loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
        w(str(i).rjust(3) + ". [" + f["severity"].upper() + "] " + f["rule"] + " " + f["title"] + "\n")
        w("     where : " + loc + ("  [" + f["service"] + "]" if f["service"] else "") + "\n")
        if f["evidence"]:
            w("     line  : " + f["evidence"] + "\n")
        w("     maps  : " + " | ".join(x for x in (f["cwe"], f["mitre"], f["cis"],
                                                   "NIST " + f["nist"] if f["nist"] else "") if x) + "\n")
        for ln in textwrap.wrap("why   : " + f["detail"], 96, subsequent_indent="             "):
            w("     " + ln + "\n")
        for ln in textwrap.wrap("fix   : " + f["fix"], 96, subsequent_indent="             "):
            w("     " + ln + "\n")
        w("\n")
    if rep.get("passes"):
        w("PASSED CHECKS\n" + "-" * 70 + "\n")
        for p in rep["passes"]:
            w("  [ok] " + p["check"] + " (" + p["scope"] + ")\n")
    w("\n-- " + __website__ + " | read-only audit, no files were modified --\n")
    return out.getvalue() + accepted_text(rep)

def _md_esc(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_md(rep: Dict[str, Any], min_sev: str = "info") -> str:
    L: List[str] = []
    L.append("# OPamAudit report")
    L.append("")
    L.append("| Item | Value |")
    L.append("|---|---|")
    L.append("| Generated | " + rep["generated"] + " |")
    L.append("| Root | `" + rep["root"] + "` |")
    L.append("| Services | " + str(len(rep["services"])) + " |")
    L.append("| Score | **" + str(rep["score"]) + "/100** (grade **" + rep["grade"] + "**) |")
    L.append("| Findings | " + ", ".join(k + ": " + str(v) for k, v in rep["counts"].items() if v) + " |")
    L.append("")
    L.append("## Services")
    L.append("")
    L.append("| Service | auth | account | password | session | includes | bad-password simulation |")
    L.append("|---|---|---|---|---|---|---|")
    for s, d in sorted(rep["services"].items()):
        m = d["modules"]
        L.append("| " + " | ".join([_md_esc(s), str(len(m["auth"])), str(len(m["account"])),
                                     str(len(m["password"])), str(len(m["session"])),
                                     _md_esc(", ".join(d["includes"]) or "-"),
                                     d.get("simulation", {}).get("auth", "-")]) + " |")
    items = _export_findings(rep, min_sev)
    L.append("")
    L.append("## Findings (" + str(len(items)) + ")")
    L.append("")
    L.append("| # | Severity | Rule | Title | Location | CWE | MITRE |")
    L.append("|---|---|---|---|---|---|---|")
    for i, f in enumerate(items, 1):
        loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
        L.append("| " + " | ".join([str(i), f["severity"].upper(), f["rule"], _md_esc(f["title"]),
                                     "`" + _md_esc(loc) + "`", f["cwe"],
                                     _md_esc(f["mitre"].split(" ")[0])]) + " |")
    L.append("")
    L.append("## Details")
    for i, f in enumerate(items, 1):
        L.append("")
        L.append("### " + str(i) + ". " + f["rule"] + " — " + f["title"])
        L.append("")
        L.append("- **Severity:** " + f["severity"])
        L.append("- **Service:** " + (f["service"] or "-"))
        L.append("- **Location:** `" + f["file"] + (":" + str(f["line"]) if f["line"] else "") + "`")
        if f["evidence"]:
            L.append("- **Evidence:** `" + f["evidence"].replace("`", "'") + "`")
        L.append("- **Mapping:** " + " · ".join(x for x in (f["cwe"], f["mitre"], f["cis"],
                                                            "NIST SP 800-53 " + f["nist"] if f["nist"] else "") if x))
        L.append("")
        L.append(f["detail"])
        L.append("")
        L.append("> **Remediation:** " + f["fix"])
    L.append("")
    L.append("_Generated by OPamAudit " + __version__ + " — " + __website__ + "_")
    return "\n".join(L) + "\n" + accepted_text(rep, "md")

def _jsonable(rep: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in rep.items() if not k.startswith("_")}

def report_to_json(rep: Dict[str, Any], min_sev: str = "info") -> str:
    d = _jsonable(rep)
    d["findings"] = _export_findings(rep, min_sev)
    return json.dumps(d, indent=2, default=str)

_CSV_FIELDS = ["severity", "rule", "title", "service", "file", "line", "evidence", "cwe",
               "mitre", "cis", "nist", "detail", "fix"]

def report_to_csv(rep: Dict[str, Any], min_sev: str = "info") -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=_CSV_FIELDS, extrasaction="ignore")
    w.writeheader()
    for f in _export_findings(rep, min_sev):
        w.writerow(f)
    return buf.getvalue()

def report_to_sarif(rep: Dict[str, Any], min_sev: str = "info") -> str:
    items = _export_findings(rep, min_sev)
    used = sorted({f["rule"] for f in items})
    rules = []
    for rid in used:
        r = rule_for(rid)
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]", "", r["title"].title())[:60],
            "shortDescription": {"text": r["title"]},
            "fullDescription": {"text": r["why"]},
            "help": {"text": r["fix"], "markdown": "**Remediation:** " + r["fix"]},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(r["severity"], "note")},
            "properties": {"tags": [t for t in ("security", "pam", r["cwe"], r["cis"]) if t],
                           "security-severity": {"critical": "9.5", "high": "8.0", "medium": "5.5",
                                                 "low": "3.0"}.get(r["severity"], "1.0"),
                           "mitre": r["mitre"], "nist": r["nist"]},
        })
    results = []
    for f in items:
        uri = f["file"].lstrip("/") or "etc/pam.d"
        loc: Dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
        if f["line"]:
            loc["physicalLocation"]["region"] = {"startLine": int(f["line"])}
        fp = hashlib.sha256("|".join([f["rule"], f["file"], str(f["line"]), f["evidence"]])
                            .encode("utf-8")).hexdigest()[:32]
        results.append({
            "ruleId": f["rule"], "level": _SARIF_LEVEL.get(f["severity"], "note"),
            "message": {"text": f["title"] + (" — " + f["evidence"] if f["evidence"] else "")},
            "locations": [loc], "partialFingerprints": {"opamaudit/v1": fp},
            "properties": {"severity": f["severity"], "service": f["service"]},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "OPamAudit", "version": __version__,
                                "informationUri": "https://" + __website__, "rules": rules}},
            "originalUriBaseIds": {"ROOT": {"uri": Path(rep["root"]).as_uri() + "/"
                                            if Path(rep["root"]).is_absolute() else rep["root"]}},
            "results": results,
            "invocations": [{"executionSuccessful": True,
                             "endTimeUtc": rep.get("generated_utc", "")}],
        }],
    }
    return json.dumps(sarif, indent=2)

EXPORTERS: Dict[str, Tuple[Callable[[Dict[str, Any], str], str], str]] = {
    "txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"), "json": (report_to_json, ".json"),
    "csv": (report_to_csv, ".csv"), "sarif": (report_to_sarif, ".sarif"),
    "html": (report_to_html, ".html"),
}
