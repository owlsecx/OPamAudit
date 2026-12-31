from __future__ import annotations

from .compare import show_diff
from .compare import read_report
from .compare import compare_reports
from .accepted import apply_accepted
from .accepted import load_accepted
from .colour_design_system import _strip_ansi
import io
import contextlib
from pathlib import Path
from typing import List, Optional
import argparse
import json
import sys

from .identity_constants import __version__
from .colour_design_system import set_no_color
from .config import CONFIG
from .demo_selftest import run_demo
from .exports import EXPORTERS
from .interactive_modules import _progress
from .orchestration import run_audit
from .pam_parser import PAM_TYPES
from .rendering import render_report, render_rule_info, render_rules, render_simulation, render_stack
from .severity_model import normalize_sev, sev_at_least
from .tree_model import PamTree, resolve_service

# ═══════════════════════════════════════════════════════════════
# CLI mode
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  OPamAudit --scan                               audit the live system (read-only)
  OPamAudit --root /cases/host01 --scan          audit a collected filesystem tree
  OPamAudit --service sshd --service su          audit selected services only
  OPamAudit --stack sshd                         show the resolved stack + simulation
  OPamAudit --pwquality --faillock --login-defs  companion files only
  OPamAudit --scan --format sarif -o pam.sarif   SARIF for code-scanning dashboards
  OPamAudit --scan --min-severity medium --fail-on high   CI gate (exit 2)
  OPamAudit --list-rules | --rule-info PAM-004
  OPamAudit --scan -o report.html --accept accepted.json
  OPamAudit --scan --baseline old.json    what is new, what was resolved
  OPamAudit --demo                               self-test (exit 3 on missed detection)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 self-test failure
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OPamAudit", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OPamAudit — offline Linux PAM configuration auditor (read-only)")
    parser.add_argument("--root", metavar="DIR", help="filesystem root to audit (default /)")
    parser.add_argument("--service", action="append", metavar="NAME",
                        help="audit only this pam.d service (repeatable, globs ok)")
    parser.add_argument("--scan", action="store_true", help="full audit (default action)")
    parser.add_argument("--pwquality", action="store_true", help="audit pwquality.conf")
    parser.add_argument("--faillock", action="store_true", help="audit faillock.conf")
    parser.add_argument("--login-defs", action="store_true", help="audit /etc/login.defs")
    parser.add_argument("--stack", metavar="NAME", help="print the resolved stack of a service")
    parser.add_argument("--simulate", metavar="NAME", help="trace the bypass simulator for a service")
    parser.add_argument("--min-severity", metavar="SEV", default=None,
                        help="hide findings below SEV (critical|high|medium|low|info)")
    parser.add_argument("--fail-on", metavar="SEV", help="exit 2 if any finding ≥ SEV")
    parser.add_argument("--format", choices=list(EXPORTERS), help="output format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("-o", "--output", metavar="FILE", help="write report to FILE")
    parser.add_argument("--no-sim", action="store_true", help="disable the stack simulator")
    parser.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    parser.add_argument("--baseline", metavar="OLD.json",
                        help="audit, then show what is new and what was resolved since a saved report")
    parser.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    parser.add_argument("--no-modules", action="store_true", help="skip module presence checks")
    parser.add_argument("--no-perms", action="store_true", help="skip permission checks")
    parser.add_argument("--show-pass", action="store_true", help="list passed checks")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no why/fix)")
    parser.add_argument("--list-rules", action="store_true", help="list the rule catalogue")
    parser.add_argument("--rule-info", metavar="ID", help="show one rule in detail")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OPamAudit {__version__} — Professional Edition")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    fmt = ("json" if args.json else args.format) or (by_name if by_name in EXPORTERS else "txt")
    if args.compare:
        try:
            diff = compare_reports(*(read_report(p) for p in args.compare))
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt, args.output, normalize_sev(args.fail_on, "high") if args.fail_on else "none", _emit)
    if args.list_rules:
        render_rules()
        return 0
    if args.rule_info:
        return 0 if render_rule_info(args.rule_info) else 1
    if args.demo:
        if not args.output:
            return run_demo(True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_demo(True)
        return _emit(_strip_ansi(buf.getvalue()), args.output) or rc

    root = args.root or CONFIG.get("root", "/")
    rp = Path(root).expanduser()
    if not rp.is_dir():
        print(f"[ERROR] root is not a directory: {rp}", file=sys.stderr)
        return 1
    tree = PamTree(str(rp))
    if not (tree.pamd.is_dir() or (rp / "etc" / "pam.conf").is_file() or (rp / "etc" / "login.defs").is_file()
            or (rp / "etc" / "security").is_dir()):
        print(f"[ERROR] not graded: no PAM configuration under {rp}", file=sys.stderr)
        return 1

    if args.stack or args.simulate:
        name = args.stack or args.simulate
        if tree.lines_for(name) is None:
            print(f"[ERROR] service '{name}' not found under {rp}", file=sys.stderr)
            return 1
        res = resolve_service(tree, name)
        if args.format == "json" or args.json:
            return _emit(json.dumps({t: [x.to_dict() for x in res.stacks[t]] for t in PAM_TYPES},
                                    indent=2), args.output)
        if args.stack:
            render_stack(res, not args.no_sim)
        else:
            render_simulation(res, "auth")
            render_simulation(res, "account")
        return 0

    min_sev = normalize_sev(args.min_severity or CONFIG.get("min_severity", "info"))
    cfg = {}
    if args.no_sim:
        cfg["simulate"] = False
    if args.no_modules:
        cfg["check_modules"] = False
    if args.no_perms:
        cfg["check_perms"] = False

    parts: Optional[List[str]] = None
    only = [p for p, flag in (("pwquality", args.pwquality), ("faillock", args.faillock),
                              ("login-defs", args.login_defs)) if flag]
    if only and not args.scan and not args.service:
        parts = only
    elif args.service and not args.scan:
        parts = ["pam", "modules"] + only
    interactive_out = fmt == "txt" and not args.output and sys.stdout.isatty()
    prog = _progress if interactive_out else None
    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    rep = run_audit(str(rp), args.service, parts, cfg, progress=prog)
    if args.service and not rep["services"]:
        print("[ERROR] service not found: " + ", ".join(args.service), file=sys.stderr)
        return 1
    if accepted:
        rep = apply_accepted(rep, accepted)
    rep["min_severity"] = min_sev
    if args.baseline:
        try:
            diff = compare_reports(read_report(args.baseline), rep)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt, args.output, normalize_sev(args.fail_on, "high") if args.fail_on else "none", _emit)

    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](rep, min_sev), args.output)
    else:
        render_report(rep, min_sev, not args.quiet, args.show_pass or CONFIG.get("show_pass", False))
        rc = 0
    if rc:
        return rc
    if args.fail_on:
        floor = normalize_sev(args.fail_on, "high")
        hits = [f for f in rep["findings"] if sev_at_least(f["severity"], floor)]
        if hits:
            print(f"[FAIL] {len(hits)} finding(s) at or above '{floor}'", file=sys.stderr)
            return 2
    return 0
