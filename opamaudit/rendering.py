from __future__ import annotations

from .accepted import accepted_text
from typing import Any, Dict, List, Optional, Set
import os

from .colour_design_system import C, color
from .orchestration import filter_findings, grade_color
from .pam_parser import PAM_TYPES, PamLine, SCRIPT_MODULES
from .rule_catalogue import RULES
from .severity_model import SEVERITIES, _SEV_COLOR, sev_label
from .simulator import simulate_stack
from .tree_model import Resolved
from .ui_primitives import err, hint, info, ok, print_header, section, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# Rendering
# ═══════════════════════════════════════════════════════════════


def score_bar(score: float, width: int = 20) -> str:
    filled = int(round(width * max(0.0, min(100.0, score)) / 100))
    clr = C.GREEN if score >= 75 else C.YELLOW if score >= 50 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_summary(rep: Dict[str, Any]) -> None:
    section("Summary")
    print(f"  │ Root         : {color(rep['root'], C.CYAN)}"
          + color("  (live system)" if rep.get("live") else "  (collected tree)", C.DIM))
    print(f"  │ Services     : {len(rep['services'])}"
          + (color("  (legacy /etc/pam.conf)", C.DIM) if rep.get("legacy_pam_conf") else ""))
    print(f"  │ Findings     : {len(rep['findings'])}   "
          + "  ".join(color(f"{s}:{rep['counts'].get(s, 0)}", _SEV_COLOR[s])
                      for s in SEVERITIES[:5] if rep['counts'].get(s, 0)))
    print(f"  │ Score        : {score_bar(rep['score'])} {rep['score']:5.1f}/100   "
          f"Grade {grade_color(rep['grade'])}")
    print(f"  │ Elapsed      : {rep['elapsed']}s")
    if not rep.get("pamd_present") and not rep.get("legacy_pam_conf"):
        warn("No /etc/pam.d directory or /etc/pam.conf found under this root.")
    for e in rep.get("read_errors", [])[:5]:
        warn(e)
    for m in rep.get("missing_services", []):
        warn(f"Service '{m}' not found in pam.d.")

def render_services(rep: Dict[str, Any]) -> None:
    if not rep["services"]:
        return
    section("Services")
    rows = []
    for s, d in sorted(rep["services"].items()):
        sim = d.get("simulation", {})
        a_s = sim.get("auth", "-")
        a_c = color(a_s, C.RED + C.BOLD) if a_s == "PASS" else color(a_s, C.GREEN) if a_s == "FAIL" else a_s
        rows.append([s, str(len(d["modules"]["auth"])), str(len(d["modules"]["account"])),
                     str(len(d["modules"]["password"])), str(len(d["modules"]["session"])),
                     ", ".join(d["includes"])[:30] or "-", a_c, str(d["findings"])])
    table(["Service", "auth", "acct", "pass", "sess", "Includes", "BadPw sim", "Find"], rows)
    hint("BadPw sim = auth stack result when every credential check fails (PASS = bypass).")

def render_finding(f: Dict[str, Any], idx: int, verbose: bool = True) -> None:
    loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
    print(f"  │ {color(f'{idx:>3}.', C.DIM)} {sev_label(f['severity'])} "
          f"{color(f['rule'], C.MAGENTA)} {color(f['title'], C.WHITE + C.BOLD)}")
    print(f"  │      {color('where  :', C.DIM)} {loc}"
          + (color("  [" + f["service"] + "]", C.CYAN) if f["service"] else ""))
    if f["evidence"]:
        print(f"  │      {color('line   :', C.DIM)} {color(f['evidence'][:110], C.YELLOW)}")
    if verbose:
        maps = " · ".join(x for x in (f["cwe"], f["mitre"].split(" ")[0] if f["mitre"] else "",
                                      f["cis"], ("NIST " + f["nist"]) if f["nist"] else "") if x)
        if maps:
            print(f"  │      {color('maps   :', C.DIM)} {color(maps, C.BLUE)}")
        wrap_print("why: " + f["detail"], indent=9)
        wrap_print("fix: " + f["fix"], indent=9, clr=C.GREEN)

def render_findings(rep: Dict[str, Any], min_sev: str = "info", verbose: bool = True,
                    categories: Optional[List[str]] = None) -> int:
    items = filter_findings(rep, min_sev)
    if categories:
        items = [f for f in items if f["category"] in categories]
    section(f"Findings ({len(items)})")
    if not items:
        ok("No findings at or above '" + min_sev + "'.")
        return 0
    for i, f in enumerate(items, 1):
        render_finding(f, i, verbose)
        print("  │")
    return len(items)

def render_passes(rep: Dict[str, Any]) -> None:
    if not rep.get("passes"):
        return
    section("Passed checks")
    for p in rep["passes"][:60]:
        print(f"  │ {color('[✔]', C.GREEN)} {p['check']}" + color(f"  ({p['scope']})", C.DIM))

def render_report(rep: Dict[str, Any], min_sev: str = "info", verbose: bool = True,
                  show_pass: bool = False) -> None:
    print_header("OPamAudit Report")
    render_summary(rep)
    render_services(rep)
    render_findings(rep, min_sev, verbose)
    if show_pass:
        render_passes(rep)
    top = top_actions(rep)
    if top:
        section("Top priority fixes")
        for i, f in enumerate(top, 1):
            print(f"  │ {i}. {sev_label(f['severity'])} {f['rule']} {f['title']}")
    print(accepted_text(rep), end="")

def top_actions(rep: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    seen: Set[str] = set()
    out = []
    for f in rep["findings"]:
        if f["severity"] in ("info", "pass") or f["rule"] in seen:
            continue
        seen.add(f["rule"])
        out.append(f)
        if len(out) >= n:
            break
    return out

def render_stack(res: Resolved, simulate: bool = True) -> None:
    print_header(f"Resolved PAM stack — {res.service}")
    for t in PAM_TYPES:
        section(t.upper())
        stack = res.stacks[t]
        if not stack:
            print("  │ " + color("(empty)", C.DIM))
            continue

        def show(lst: List[PamLine], depth: int) -> None:
            for x in lst:
                pad = "  " * depth
                src = os.path.basename(x.file) + ":" + str(x.lineno)
                if x.control == "substack":
                    print(f"  │ {pad}{color('substack', C.MAGENTA)} {x.target} "
                          + color(f"({src})", C.DIM))
                    show(x.children, depth + 1)
                    continue
                mclr = C.RED if x.module in ("pam_permit", "pam_exec") or x.module in SCRIPT_MODULES \
                    else C.GREEN if x.module in ("pam_deny", "pam_faillock", "pam_pwquality") else C.WHITE
                ctl = x.control_str()
                print(f"  │ {pad}{color(f'{ctl:<34}', C.CYAN)} {color(x.module or '?', mclr)} "
                      f"{color(' '.join(x.args)[:50], C.DIM)} {color(src, C.DIM)}")
        show(stack, 0)
        if simulate and t in ("auth", "account"):
            tr: List[str] = []
            r = simulate_stack(stack, t, trace=tr)
            rc = color(r, C.RED + C.BOLD) if r == "PASS" else color(r, C.GREEN)
            print(f"  │ {color('simulation (all credentials fail):', C.DIM)} {rc}")
    for p in res.problems:
        warn(f"{p['rule']} {p['file']}:{p['line']} {p['evidence']}")

def render_simulation(res: Resolved, ptype: str) -> str:
    tr: List[str] = []
    r = simulate_stack(res.stacks.get(ptype, []), ptype, trace=tr)
    section(f"{res.service} / {ptype} — scenario: every credential check fails")
    for ln in tr:
        print("  │ " + ln)
    print("  │")
    if r == "PASS":
        err(f"{ptype} stack returns PAM_SUCCESS → FAIL-OPEN / BYPASS")
    else:
        ok(f"{ptype} stack denies (fails closed).")
    return r

def render_rules(category: Optional[str] = None) -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in sorted(RULES.items()):
        if category and r["category"] != category:
            continue
        rows.append([rid, sev_label(r["severity"]), r["category"], r["title"][:52], r["cwe"]])
    table(["ID", "Severity", "Category", "Title", "CWE"], rows, max_col=56)
    print()
    info(f"{len(rows)} rules.  CIS / NIST / MITRE mappings shown with --rule-info ID.")

def render_rule_info(rid: str) -> bool:
    r = RULES.get(rid.upper())
    if not r:
        err(f"Unknown rule {rid}")
        return False
    print_header(f"{r['id']} — {r['title']}")
    for k, lbl in (("severity", "Severity"), ("category", "Category"), ("cwe", "CWE"),
                   ("mitre", "MITRE"), ("cis", "CIS"), ("nist", "NIST 800-53")):
        print(f"  │ {lbl:<12}: {r[k] or '-'}")
    print("  │")
    wrap_print("Why: " + r["why"], indent=4, clr=C.WHITE)
    wrap_print("Fix: " + r["fix"], indent=4, clr=C.GREEN)
    return True
