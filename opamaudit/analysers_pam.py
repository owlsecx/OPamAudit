from __future__ import annotations

from typing import Dict
import os
import re

from .audit_context import Audit
from .companion_parsers import _to_int
from .pam_parser import CREDENTIAL_MODULES, DIRECTORY_MODULES, KNOWN_MODULES, LOGIN_SERVICES, PAM_TYPES, PamLine, QUALITY_MODULES, SCRIPT_MODULES, SU_FAMILY, USER_WRITABLE_PREFIXES, WEAK_HASHES
from .simulator import simulate_stack
from .tree_model import Resolved

# ═══════════════════════════════════════════════════════════════
# Analysers — PAM stacks
# ═══════════════════════════════════════════════════════════════


_HASH_ORDER = ("yescrypt", "gost_yescrypt", "sha512", "blowfish", "sha256", "md5", "bigcrypt")

def _hash_of(pl: PamLine) -> str:
    for h in _HASH_ORDER:
        if pl.has(h):
            return h
    return ""

def check_parse_errors(a: Audit) -> None:
    for name, lines in list(a.tree.files.items()) + [("pam.conf:" + k, v) for k, v in a.tree.legacy.items()]:
        for pl in lines:
            if pl.error:
                a.add_pl("PAM-084", name, pl, detail=f"Parser: {pl.error}.")

def check_line_rules(a: Audit, svc: str, res: Resolved) -> None:
    """Rules that only need a single line (evaluated on resolved stacks)."""
    for ptype in PAM_TYPES:
        for pl in res.flat(ptype):
            m = pl.module
            if not m:
                continue
            # nullok
            if m in ("pam_unix", "pam_unix2", "pam_extrausers"):
                if pl.has("nullok_secure"):
                    a.add_pl("PAM-003", svc, pl)
                elif pl.has("nullok"):
                    a.add_pl("PAM-001" if ptype == "auth" else "PAM-002", svc, pl,
                             severity=None if ptype in ("auth", "password") else "low")
                if pl.has("broken_shadow"):
                    a.add_pl("PAM-030", svc, pl)
                if pl.has("nodelay") and ptype == "auth":
                    a.add_pl("PAM-048", svc, pl)
            # debug flags
            if pl.has("debug") or pl.arg("debug") not in (None, "", "0"):
                a.add_pl("PAM-080", svc, pl)
            # pam_permit misplacement
            if m == "pam_permit" and pl.is_success_shortcut():
                a.add_pl("PAM-005" if ptype == "auth" else "PAM-007", svc, pl)
            # pam_deny ineffective
            if m == "pam_deny" and (pl.control in ("optional", "sufficient")
                                    or (pl.cmap and pl.action_for("auth_err") in ("ignore", "ok", "done"))):
                a.add_pl("PAM-009", svc, pl)
            # rootok
            if m == "pam_rootok" and pl.is_success_shortcut() and ptype == "auth":
                base = svc.split(":")[-1]
                if base not in SU_FAMILY:
                    a.add_pl("PAM-010", svc, pl)
            # succeed_if as authenticator
            if m == "pam_succeed_if" and ptype == "auth" and pl.control == "sufficient":
                a.add_pl("PAM-011", svc, pl)
            # listfile onerr=succeed
            if m in ("pam_listfile", "pam_access", "pam_time", "pam_group") and \
                    (pl.arg("onerr") or "").lower() == "succeed":
                a.add_pl("PAM-012", svc, pl)
            # bracket mapping failure → ok/done
            if pl.cmap and m not in ("pam_permit",):
                bad_maps = [k + "=" + v for k, v in pl.cmap.items()
                            if k not in ("success", "new_authtok_reqd", "ignore")
                            and v in ("ok", "done")]
                if bad_maps and m != "pam_faillock" and ptype in ("auth", "account"):
                    a.add_pl("PAM-013", svc, pl, detail="Mappings: " + ", ".join(bad_maps) + ".")
            # pam_env user_readenv
            if m == "pam_env" and (pl.arg("user_readenv") or "0").strip() not in ("0", ""):
                a.add_pl("PAM-050", svc, pl)
            # pam_exec
            if m == "pam_exec":
                prog = ""
                for x in pl.args:
                    if x.startswith("/") or (x and not "=" in x and x not in (
                            "debug", "expose_authtok", "seteuid", "quiet", "quiet_log",
                            "stdout", "log", "type")):
                        prog = x
                        break
                if any(prog.startswith(p) for p in USER_WRITABLE_PREFIXES) or "/../" in prog:
                    a.add_pl("PAM-052", svc, pl, detail=f"Program: {prog}.")
                else:
                    a.add_pl("PAM-051", svc, pl, detail=f"Program: {prog or '(unknown)'}.")
                if pl.has("expose_authtok"):
                    a.add_pl("PAM-053", svc, pl)
                if prog:
                    _check_exec_target(a, svc, pl, prog)
            if m in SCRIPT_MODULES:
                a.add_pl("PAM-054", svc, pl)
            # module path
            mp = pl.module_path
            if mp.startswith("/"):
                d = os.path.dirname(mp)
                if not re.match(r"^/(usr/)?lib(64|32)?(/[a-z0-9_]+-linux-gnu[a-z0-9_]*)?/security$", d):
                    a.add_pl("PAM-055", svc, pl, detail=f"Path: {mp}.")
            if m not in KNOWN_MODULES:
                a.add_pl("PAM-056", svc, pl, detail=f"Module: {m}.")
            # tally
            if m in ("pam_tally", "pam_tally2"):
                a.add_pl("PAM-041", svc, pl)
            # pam_ldap TLS hints on the line itself
            if m == "pam_ldap":
                cfg_arg = pl.arg("config")
                if cfg_arg:
                    a.facts.setdefault("ldap_configs", set()).add(cfg_arg)
            # umask
            if m in ("pam_umask", "pam_mkhomedir"):
                um = pl.arg("umask")
                if um:
                    v = _to_int("0o" + um.lstrip("0") if um.strip("0") else "0", None)
                    if v is not None and (v & 0o007) == 0:
                        a.add_pl("PAM-092", svc, pl, detail=f"umask={um}.")
            # wheel
            if m == "pam_wheel":
                if pl.has("trust"):
                    a.add_pl("PAM-071", svc, pl)
                if not pl.has("use_uid") and not pl.has("trust"):
                    a.add_pl("PAM-072", svc, pl)
                if pl.control == "optional" or (pl.cmap and pl.action_for("perm_denied") == "ignore"):
                    a.add_pl("PAM-073", svc, pl)
            # rounds
            if m == "pam_unix" and ptype == "password":
                rounds = pl.int_arg("rounds")
                if rounds is not None and pl.has("sha512") and rounds < int(a.cfg["sha_rounds_min"]):
                    a.add_pl("PAM-022", svc, pl, detail=f"rounds={rounds}.")

def _check_exec_target(a: Audit, svc: str, pl: PamLine, prog: str) -> None:
    """Inspect the pam_exec program inside the tree (read-only stat)."""
    try:
        p = a.tree.p(prog)
        if p.exists():
            st = p.stat()
            if st.st_mode & 0o022:
                a.add_pl("PAM-052", svc, pl,
                         detail=f"Program {prog} is group/world-writable (mode {oct(st.st_mode & 0o7777)}).")
    except OSError:
        pass

def _types_present(res: Resolved, ptype: str) -> bool:
    return any(x.module for x in res.flat(ptype))

def check_stack_rules(a: Audit, svc: str, res: Resolved) -> None:
    auth = res.flat("auth")
    pw = res.flat("password")
    acct = res.flat("account")
    sess = res.flat("session")
    auth_mods = [x.module for x in auth]
    pw_mods = [x.module for x in pw]
    has_cred = any(m in CREDENTIAL_MODULES and m not in ("pam_rootok", "pam_wheel", "pam_securetty",
                                                         "pam_nologin", "pam_access", "pam_listfile",
                                                         "pam_shells", "pam_time", "pam_usertype")
                   for m in auth_mods)
    base = svc.split(":")[-1]

    # ── simulation ──
    if a.cfg.get("simulate", True):
        sim: Dict[str, str] = {}
        if auth:
            r = simulate_stack(auth, "auth")
            sim["auth"] = r
            greeter = base.endswith("-greeter") or base in ("gdm-launch-environment", "sddm-greeter")
            if r == "PASS" and (greeter or base.endswith("-autologin")):
                a.add("PAM-004", svc, auth[0].file, auth[0].lineno, severity="info",
                      evidence="auth: " + " | ".join(x.module for x in auth)[:200],
                      detail=("The greeter of a display manager runs under its own account, no user signs in with it."
                              if greeter else "Used only when automatic login is switched on in the display manager."))
            elif r == "PASS" and base not in ("other",):
                first = auth[0]
                a.add(  "PAM-004", svc, first.file, first.lineno,
                        evidence="auth: " + " | ".join(x.module + "(" + x.control_str() + ")" for x in auth)[:300])
            elif r == "FAIL":
                a.passed("auth stack fails closed", svc)
        if acct:
            r = simulate_stack(acct, "account")
            sim["account"] = r
            if r == "PASS" and any(m in ("pam_unix", "pam_sss", "pam_ldap", "pam_winbind")
                                   for m in (x.module for x in acct)):
                a.add("PAM-006", svc, acct[0].file, acct[0].lineno,
                      evidence="account: " + " | ".join(x.module + "(" + x.control_str() + ")" for x in acct)[:300])
        a.sim[svc] = sim

    # ── pam_deny after success jumps ──
    for stack, label in ((auth, "auth"), (acct, "account")):
        jumps = [x for x in stack if x.cmap and x.cmap.get("success", "").isdigit()]
        if jumps and not any(x.module == "pam_deny" for x in stack):
            a.add("PAM-008", svc, jumps[-1].file, jumps[-1].lineno, jumps[-1].raw,
                  detail=f"{label} stack.")

    # ── directory fallback ──
    if auth:
        dirs = [x for x in auth if x.module in DIRECTORY_MODULES and x.control == "sufficient"]
        if dirs and not any(x.module == "pam_deny" for x in auth) and auth[-1].module == "pam_permit":
            a.add("PAM-062", svc, dirs[0].file, dirs[0].lineno, dirs[0].raw)

    # ── lockout ──
    interactive = base in LOGIN_SERVICES or base.startswith("common-auth") or base in (
        "system-auth", "password-auth", "common-auth")
    if auth and has_cred and interactive:
        if "pam_faillock" not in auth_mods and "pam_tally2" not in auth_mods and "pam_tally" not in auth_mods:
            a.add("PAM-040", svc, auth[0].file, auth[0].lineno, evidence="auth: " + ", ".join(auth_mods))
        elif "pam_faillock" in auth_mods:
            fl = [x for x in auth if x.module == "pam_faillock"]
            pre = any(x.has("preauth") for x in fl)
            fail = any(x.has("authfail") for x in fl)
            acc = any(x.module == "pam_faillock" for x in acct)
            missing = [n for n, okk in (("preauth", pre), ("authfail", fail), ("account", acc)) if not okk]
            if missing:
                a.add("PAM-042", svc, fl[0].file, fl[0].lineno, fl[0].raw,
                      detail="Missing: " + ", ".join(missing) + ".")
            for x in fl:
                deny = x.int_arg("deny")
                if deny is not None and (deny == 0 or deny > int(a.cfg["faillock_deny_max"])):
                    a.add_pl("PAM-043", svc, x, detail=f"deny={deny}.")
                ut = x.int_arg("unlock_time")
                if ut is not None and 0 < ut < int(a.cfg["unlock_time_min"]):
                    a.add_pl("PAM-044", svc, x, detail=f"unlock_time={ut}.")
            if not missing:
                a.passed("faillock preauth/authfail/account present", svc)
        if "pam_tally2" in auth_mods:
            for x in auth:
                if x.module == "pam_tally2":
                    deny = x.int_arg("deny")
                    if deny is None or deny == 0 or deny > int(a.cfg["faillock_deny_max"]):
                        a.add_pl("PAM-043", svc, x, detail=f"deny={deny}.")

    # ── password policy ──
    unix_pw = [x for x in pw if x.module in ("pam_unix", "pam_unix2")]
    if unix_pw:
        a.facts.setdefault("pam_unix_password", True)
        for x in unix_pw:
            h = _hash_of(x)
            if h in WEAK_HASHES or (not h and x.has("bigcrypt")):
                a.add_pl("PAM-020", svc, x, detail=f"Algorithm: {h}.")
            elif not h:
                defs = a.facts.get("encrypt_method", "")
                if defs.upper() not in ("SHA512", "YESCRYPT", "GOST_YESCRYPT", "BCRYPT"):
                    a.add_pl("PAM-021", svc, x,
                             detail=f"login.defs ENCRYPT_METHOD={defs or 'unset'}.")
            else:
                a.passed(f"pam_unix uses {h}", svc)
        has_quality = any(m in QUALITY_MODULES for m in pw_mods)
        if not has_quality:
            a.add("PAM-023", svc, unix_pw[0].file, unix_pw[0].lineno,
                  evidence="password: " + ", ".join(pw_mods))
            for x in unix_pw:
                if not x.has("obscure") and not x.has("minlen"):
                    a.add_pl("PAM-024", svc, x)
                ml = x.int_arg("minlen")
                if ml is not None and ml < int(a.cfg["min_password_len"]):
                    a.add_pl("PAM-025", svc, x, detail=f"minlen={ml}.")
        else:
            q_idx = max(i for i, m in enumerate(pw_mods) if m in QUALITY_MODULES)
            for x in unix_pw:
                if pw.index(x) > q_idx and not x.has("use_authtok"):
                    a.add_pl("PAM-026", svc, x)
            for x in pw:
                if x.module in QUALITY_MODULES:
                    ml = x.int_arg("minlen")
                    if ml is not None and ml < int(a.cfg["min_password_len"]):
                        a.add_pl("PAM-025", svc, x, detail=f"minlen={ml} on module line.")
                    if x.module == "pam_cracklib" and not x.has("enforce_for_root") and \
                            not a.facts.get("pwq_enforce_root"):
                        a.add_pl("PAM-029", svc, x)
                    if x.module == "pam_pwquality" and (x.int_arg("enforcing") == 0):
                        a.add_pl("PWQ-001", svc, x)
                    if x.module == "pam_pwquality" and not x.has("enforce_for_root") and \
                            not a.facts.get("pwq_enforce_root"):
                        a.add_pl("PAM-029", svc, x)
        # history
        remember_vals = [x.int_arg("remember") for x in unix_pw if x.int_arg("remember") is not None]
        hist = [x for x in pw if x.module == "pam_pwhistory"]
        hist_conf = a.facts.get("pwhistory_remember")
        if not hist and not remember_vals:
            a.add("PAM-027", svc, unix_pw[0].file, unix_pw[0].lineno,
                  evidence="password: " + ", ".join(pw_mods))
        else:
            vals = remember_vals + [x.int_arg("remember") if x.int_arg("remember") is not None
                                    else (hist_conf if hist_conf is not None else 10) for x in hist]
            best = max(v for v in vals if v is not None) if vals else 0
            if best < int(a.cfg["remember_min"]):
                src = (hist or unix_pw)[0]
                a.add_pl("PAM-028", svc, src, detail=f"remember={best}.")
            else:
                a.passed(f"password history remember={best}", svc)

    # ── su / wheel ──
    if base in ("su", "su-l") and auth:
        if "pam_wheel" not in auth_mods:
            a.add("PAM-070", svc, auth[0].file, auth[0].lineno, evidence="auth: " + ", ".join(auth_mods))
        else:
            a.passed("su restricted by pam_wheel", svc)

    # ── session limits ──
    if base in ("login", "sshd") and sess and "pam_limits" not in [x.module for x in sess]:
        a.add("PAM-091", svc, sess[0].file, sess[0].lineno, evidence="session: " +
              ", ".join(x.module for x in sess))

    # ── empty groups ──
    if base in ("login", "sshd", "su", "sudo", "passwd"):
        for t in PAM_TYPES:
            if not _types_present(res, t) and not (base == "passwd" and t != "password"):
                a.add("PAM-086", svc, "/etc/pam.d/" + base, 0, evidence=f"no '{t}' modules")

    # ── skipped common includes (Debian family) ──
    if a.tree.has_common() and not base.startswith("common-") and base not in ("other",):
        src = a.tree.lines_for(base) or []
        for t in PAM_TYPES:
            common = "common-" + t
            if a.tree.lines_for(common) is None:
                continue
            included = any((x.control in ("include", "substack", "@include")) and
                           os.path.basename(x.target) == common for x in src)
            own = [x for x in src if x.ptype == t and x.module and not x.error and
                   x.module not in ("pam_permit", "pam_rootok", "pam_deny", "pam_nologin",
                                    "pam_env", "pam_limits", "pam_loginuid", "pam_keyinit",
                                    "pam_selinux", "pam_systemd", "pam_motd", "pam_mail",
                                    "pam_lastlog", "pam_umask", "pam_wheel", "pam_securetty",
                                    "pam_xauth", "pam_succeed_if", "pam_faildelay", "pam_warn",
                                    "pam_shells", "pam_mkhomedir", "pam_access", "pam_time",
                                    "pam_tty_audit", "pam_namespace", "pam_group")]
            if own and not included:
                a.add("PAM-081", svc, own[0].file, own[0].lineno, own[0].raw,
                      detail=f"'{t}' stack is private (no @include {common}).")

def check_other(a: Audit) -> None:
    src = a.tree.lines_for("other")
    if src is None:
        if a.tree.files:
            a.add("PAM-085", "other", "/etc/pam.d/other", 0, "file missing",
                  detail="No /etc/pam.d/other — fallback behaviour depends on the build.",
                  severity="medium")
        return
    res = a.resolve("other")
    bad = []
    for t in PAM_TYPES:
        stack = res.flat(t)
        if not stack:
            continue
        if simulate_stack(stack, t) == "PASS" or not any(x.module == "pam_deny" for x in stack):
            bad.append(t)
    if bad:
        a.add("PAM-085", "other", "/etc/pam.d/other", 0, "types not denied: " + ", ".join(bad))
    else:
        a.passed("/etc/pam.d/other denies by default", "other")

def audit_service(a: Audit, svc: str) -> None:
    res = a.resolve(svc)
    for pr in res.problems:
        a.add(pr["rule"], svc, pr["file"], pr["line"], pr["evidence"])
    check_line_rules(a, svc, res)
    check_stack_rules(a, svc, res)
