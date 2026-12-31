from __future__ import annotations

from .save_clipboard import offer_save
from .compare import DIFF_FORMATS, compare_reports, read_report, render_diff
from .accepted import load_accepted
from .accepted import apply_accepted
from pathlib import Path
from typing import Any, Dict, List, Optional
import re
import sys
import time

from .identity_constants import __author__, __license__, __version__, __website__
from .colour_design_system import C, clear, color, no_color, pause, set_no_color, terminal_width
from .companion_parsers import _to_int
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_selftest import run_demo
from .orchestration import run_audit
from .rendering import render_findings, render_report, render_rule_info, render_rules, render_simulation, render_stack
from .rule_catalogue import RULES
from .save_clipboard import offer_export
from .severity_model import normalize_sev
from .simulator import simulate_stack
from .tree_model import PamTree, resolve_service
from .ui_primitives import ask, banner, err, hint, info, ok, print_header, progress_bar, section, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# Interactive modules
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {"report": None}

def _ask_root() -> Optional[str]:
    r = ask("Filesystem root to audit (/ = live, or collected tree)", CONFIG.get("root", "/"))
    p = Path(r).expanduser()
    if not p.is_dir():
        err(f"Not a directory: {p}")
        return None
    if not any((p / x).exists() for x in ("etc/pam.d", "etc/pam.conf", "etc/login.defs", "etc/security")):
        err("Not graded: no PAM configuration under this root.")
        return None
    if not (p / "etc/pam.d").is_dir() and not (p / "etc/pam.conf").is_file():
        warn("No etc/pam.d or etc/pam.conf under this root — companion files only.")
    return str(p)

def _progress(i: int, n: int, label: str) -> None:
    if no_color():
        return
    sys.stdout.write("\r" + progress_bar(i, n, 28, label[:24].ljust(24)))
    sys.stdout.flush()
    if i >= n:
        sys.stdout.write("\r" + " " * 80 + "\r")

def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return rep


def _do_audit(root: str, services: Optional[List[str]] = None,
              parts: Optional[List[str]] = None) -> Dict[str, Any]:
    info(f"Auditing {root} (read-only) ...")
    rep = _without_accepted(run_audit(root, services, parts, progress=_progress))
    _LAST["report"] = rep
    return rep

def module_full() -> None:
    print_header("Full PAM Audit")
    root = _ask_root()
    if not root:
        return
    rep = _do_audit(root)
    render_report(rep, CONFIG.get("min_severity", "info"), True, CONFIG.get("show_pass", False))
    offer_export(rep, "full")

def module_service() -> None:
    print_header("Audit Single Service")
    root = _ask_root()
    if not root:
        return
    tree = PamTree(root)
    svcs = tree.services()
    if svcs:
        info("Services: " + ", ".join(svcs[:40]) + (" …" if len(svcs) > 40 else ""))
    name = ask("Service name (glob ok, comma separated)", "sshd")
    rep = _do_audit(root, [x for x in name.split(",") if x.strip()], ["pam"])
    render_report(rep, CONFIG.get("min_severity", "info"), True, CONFIG.get("show_pass", False))
    offer_export(rep, re.sub(r"[^A-Za-z0-9_-]", "_", name)[:30])

def module_stack() -> None:
    print_header("Resolved Stack Viewer")
    root = _ask_root()
    if not root:
        return
    tree = PamTree(root)
    name = ask("Service name", "sshd")
    if tree.lines_for(name) is None:
        err(f"Service '{name}' not found.")
        return
    render_stack(resolve_service(tree, name), CONFIG.get("simulate", True))

def module_simulate() -> None:
    print_header("Authentication Bypass Simulator")
    hint("Evaluates control flags exactly like libpam with every credential module failing.")
    root = _ask_root()
    if not root:
        return
    tree = PamTree(root)
    rows = []
    for s in tree.services():
        res = resolve_service(tree, s)
        a = simulate_stack(res.stacks["auth"], "auth") if res.stacks["auth"] else "-"
        c = simulate_stack(res.stacks["account"], "account") if res.stacks["account"] else "-"
        rows.append([s, color(a, C.RED + C.BOLD) if a == "PASS" else a,
                     color(c, C.ORANGE) if c == "PASS" else c])
    section("All services")
    table(["Service", "auth", "account"], rows)
    print()
    name = ask("Trace a service (blank = skip)", "")
    if name and tree.lines_for(name) is not None:
        res = resolve_service(tree, name)
        render_simulation(res, "auth")
        render_simulation(res, "account")

def _companion(parts: List[str], cats: List[str], title: str) -> None:
    print_header(title)
    root = _ask_root()
    if not root:
        return
    rep = _do_audit(root, None, parts)
    for key in ("pwquality", "faillock", "login_defs", "pwhistory"):
        d = rep["details"].get(key)
        if d and d.get("values"):
            section(f"{key} values")
            for k, v in sorted(d["values"].items()):
                print(f"  │ {k:<28} {color(v or '(flag)', C.CYAN)}")
    render_findings(rep, CONFIG.get("min_severity", "info"), True, cats)
    offer_export(rep, parts[0])

def module_rules() -> None:
    render_rules()
    print()
    rid = ask("Show rule details (ID, blank = back)", "")
    if rid:
        render_rule_info(rid)

def module_export() -> None:
    print_header("Export Last Report")
    if not _LAST["report"]:
        warn("No audit has been run in this session yet.")
        return
    rep = _LAST["report"]
    info(f"Last report: {rep['root']} — {len(rep['findings'])} findings, grade {rep['grade']}")
    offer_export(rep, "last")

def module_demo() -> None:
    rc = run_demo(True)
    if rc:
        err(f"Exit code would be {rc}.")

def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OPamAudit; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "opamaudit-comparison.html")


def module_settings() -> None:
    print_header("Settings")
    keys = list(_DEFAULT_CONFIG)
    while True:
        print()
        for i, k in enumerate(keys, 1):
            print(f"  {color('[' + str(i) + ']', C.GREEN)} {k:<20} {color(str(CONFIG[k]), C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)} reset defaults   {color('[B]', C.RED)} back")
        ch = ask("Edit #", "B").upper()
        if ch == "B":
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored.")
            continue
        try:
            k = keys[int(ch) - 1]
        except (ValueError, IndexError):
            err("Invalid choice."); continue
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            if isinstance(cur, int):
                iv = _to_int(v)
                if iv is None or iv < 0:
                    err("Expected a non-negative integer."); continue
                CONFIG[k] = iv
            elif k == "min_severity":
                CONFIG[k] = normalize_sev(v, cur)
            else:
                CONFIG[k] = v
        if k == "no_color":
            set_no_color(CONFIG[k])
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}  (saved to {_CONFIG_FILE})")

def module_about() -> None:
    print_header("About OPamAudit")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("What it does")
    wrap_print("Parses every service in /etc/pam.d (or legacy /etc/pam.conf), resolves include, "
               "substack and @include chains, then runs a libpam-faithful state machine that "
               "proves whether a stack fails open. Companion files (login.defs, pwquality, "
               "faillock, pwhistory, securetty, sssd/ldap, pam_env) are cross-checked against "
               "CIS Linux Benchmark and NIST SP 800-53 expectations.", indent=4)
    print()
    hint("Strictly read-only: no file is modified and no PAM module is loaded.")
    hint("Use --root DIR to audit a tree collected from another host (tar of /etc, /lib*/security).")

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Audit",          "every service + companion files"),
    ("2",  C.GREEN,   "Single Service",      "audit one or more pam.d services"),
    ("3",  C.CYAN,    "Stack Viewer",        "resolved include/substack tree"),
    ("4",  C.CYAN,    "Bypass Simulator",    "prove fail-open auth/account stacks"),
    ("5",  C.CYAN,    "pwquality",           "password complexity policy"),
    ("6",  C.CYAN,    "faillock",            "lockout policy & tally"),
    ("7",  C.CYAN,    "login.defs",          "hashing, ageing, umask"),
    ("8",  C.MAGENTA, "Directory Services",  "pam_ldap / nslcd / sssd TLS"),
    ("9",  C.MAGENTA, "Rule Catalogue",      "CWE / MITRE / CIS / NIST mapping"),
    ("10", C.MAGENTA, "Export Last Report",  "TXT / MD / JSON / CSV / SARIF / HTML"),
    ("11", C.BLUE,    "Self-Test Demo",      "synthetic vulnerable tree"),
    ("C",  C.CYAN,    "Compare Reports",     "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",            "root, thresholds, severity ..."),
    ("A",  C.YELLOW,  "About",               "version & methodology"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_full,
    "2":  module_service,
    "3":  module_stack,
    "4":  module_simulate,
    "5":  lambda: _companion(["pwquality"], ["pwquality", "password"], "pwquality Policy"),
    "6":  lambda: _companion(["faillock"], ["lockout"], "faillock Policy"),
    "7":  lambda: _companion(["login-defs"], ["login.defs"], "login.defs Review"),
    "8":  lambda: _companion(["ldap", "sssd"], ["directory"], "Directory Service TLS"),
    "9":  module_rules,
    "10": module_export,
    "11": module_demo,
    "C":  module_compare,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
