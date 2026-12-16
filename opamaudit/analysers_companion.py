from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import re

from .audit_context import Audit
from .companion_parsers import _to_int, load_conf_with_dropins, parse_ini, parse_kv_conf
from .pam_parser import read_text_safe

# ═══════════════════════════════════════════════════════════════
# Analysers — companion files
# ═══════════════════════════════════════════════════════════════


def analyze_login_defs(a: Audit) -> Dict[str, Any]:
    path = "/etc/login.defs"
    txt = read_text_safe(a.tree.p(path))
    det: Dict[str, Any] = {"file": path, "present": txt is not None, "values": {}}
    if txt is None:
        a.add("DEF-011", "login.defs", path, 0, "not found")
        return det
    kv = parse_kv_conf(txt, sep=" ")
    det["values"] = {k: v for k, (v, _) in kv.items()}

    def val(k: str) -> Tuple[str, int]:
        return kv.get(k, ("", 0))

    em, ln = val("ENCRYPT_METHOD")
    a.facts["encrypt_method"] = em
    if not em:
        md5, l2 = val("MD5_CRYPT_ENAB")
        a.add("DEF-002", "login.defs", path, l2,
              "ENCRYPT_METHOD unset" + (f"; MD5_CRYPT_ENAB {md5}" if md5 else ""))
    elif em.upper() in ("DES", "MD5"):
        a.add("DEF-001", "login.defs", path, ln, f"ENCRYPT_METHOD {em}")
    else:
        a.passed(f"ENCRYPT_METHOD {em}", "login.defs")
    if em.upper() == "SHA512":
        r, l3 = val("SHA_CRYPT_MIN_ROUNDS")
        rv = _to_int(r)
        if rv is not None and rv < int(a.cfg["sha_rounds_min"]):
            a.add("DEF-003", "login.defs", path, l3, f"SHA_CRYPT_MIN_ROUNDS {r}")
    if em.upper() == "YESCRYPT":
        c, l4 = val("YESCRYPT_COST_FACTOR")
        cv = _to_int(c)
        if cv is not None and cv < 5:
            a.add("DEF-003", "login.defs", path, l4, f"YESCRYPT_COST_FACTOR {c}")
    mx, l5 = val("PASS_MAX_DAYS")
    mxv = _to_int(mx)
    if mxv is None or mxv > int(a.cfg["pass_max_days"]) or mxv < 0:
        a.add("DEF-004", "login.defs", path, l5, f"PASS_MAX_DAYS {mx or 'unset'}")
    mn, l6 = val("PASS_MIN_DAYS")
    if _to_int(mn, 0) == 0:
        a.add("DEF-005", "login.defs", path, l6, f"PASS_MIN_DAYS {mn or 'unset'}")
    wa, l7 = val("PASS_WARN_AGE")
    if _to_int(wa, 0) < 7:
        a.add("DEF-006", "login.defs", path, l7, f"PASS_WARN_AGE {wa or 'unset'}")
    um, l8 = val("UMASK")
    umv = _to_int("0o" + um.lstrip("0") if um.strip("0") else "0", None) if um else None
    if umv is not None and (umv & 0o007) != 0o007 and (umv & 0o002) == 0:
        a.add("DEF-007", "login.defs", path, l8, f"UMASK {um}")
    elif umv is not None and (umv & 0o027) != 0o027:
        a.add("DEF-007", "login.defs", path, l8, f"UMASK {um}", severity="low")
    for key in ("FAILLOG_ENAB", "SYSLOG_SU_ENAB", "SYSLOG_SG_ENAB"):
        v, l9 = val(key)
        if v.lower() == "no":
            a.add("DEF-008", "login.defs", path, l9, f"{key} {v}")
    v, l10 = val("LOG_UNKFAIL_ENAB")
    if v.lower() == "yes":
        a.add("DEF-009", "login.defs", path, l10, f"LOG_UNKFAIL_ENAB {v}")
    v, l11 = val("LOGIN_RETRIES")
    if _to_int(v, 0) > 5:
        a.add("DEF-010", "login.defs", path, l11, f"LOGIN_RETRIES {v}")
    return det

def analyze_pwquality(a: Audit) -> Dict[str, Any]:
    main = "/etc/security/pwquality.conf"
    kv, files = load_conf_with_dropins(a.tree, main, "/etc/security/pwquality.conf.d")
    det: Dict[str, Any] = {"files": files, "values": {k: v for k, (v, _) in kv.items()}}
    if not files:
        if any("pam_pwquality" in r.modules("password") for r in a.resolved.values()) or not a.resolved:
            a.add("PWQ-006", "pwquality", main, 0, "not found")
        return det
    f0 = files[0]

    def g(k: str) -> Tuple[Optional[int], int, str]:
        v, ln = kv.get(k, ("", 0))
        return _to_int(v), ln, v

    a.facts["pwq_enforce_root"] = "enforce_for_root" in kv
    minlen, ln, raw = g("minlen")
    eff = minlen if minlen is not None else 8
    if eff < int(a.cfg["min_password_len"]):
        a.add("PAM-025", "pwquality", f0, ln, f"minlen = {raw or '8 (default)'}")
    else:
        a.passed(f"pwquality minlen={eff}", "pwquality")
    minclass, ln2, _ = g("minclass")
    credits = [g(c)[0] for c in ("dcredit", "ucredit", "lcredit", "ocredit")]
    neg = sum(1 for c in credits if c is not None and c < 0)
    if (minclass or 0) < 3 and neg < 3:
        a.add("PWQ-002", "pwquality", f0, ln2, f"minclass={minclass} negative-credits={neg}")
    for k in ("dictcheck", "usercheck"):
        v, l3, raw = g(k)
        if v == 0:
            a.add("PWQ-003", "pwquality", f0, l3, f"{k} = {raw}")
    mr, l4, _ = g("maxrepeat")
    ms, l5, _ = g("maxsequence")
    if (mr is None or mr == 0 or mr > 3) and (ms is None or ms == 0 or ms > 3):
        a.add("PWQ-004", "pwquality", f0, l4 or l5, f"maxrepeat={mr} maxsequence={ms}")
    df, l6, _ = g("difok")
    if df is not None and df < 2:
        a.add("PWQ-005", "pwquality", f0, l6, f"difok = {df}")
    en, l7, raw = g("enforcing")
    if en == 0:
        a.add("PWQ-001", "pwquality", f0, l7, f"enforcing = {raw}")
    if "enforce_for_root" not in kv:
        a.add("PAM-029", "pwquality", f0, 0, "enforce_for_root not set", severity="low")
    return det

def analyze_faillock(a: Audit) -> Dict[str, Any]:
    path = "/etc/security/faillock.conf"
    txt = read_text_safe(a.tree.p(path))
    det: Dict[str, Any] = {"file": path, "present": txt is not None, "values": {}}
    if txt is None:
        uses = any("pam_faillock" in r.modules("auth") for r in a.resolved.values())
        a.add("FLK-001", "faillock", path, 0, "not found",
              severity="low" if uses else "info")
        return det
    kv = parse_kv_conf(txt)
    det["values"] = {k: v for k, (v, _) in kv.items()}
    deny_raw, ln = kv.get("deny", ("", 0))
    deny = _to_int(deny_raw, 3)
    if deny == 0 or deny > int(a.cfg["faillock_deny_max"]):
        a.add("PAM-043", "faillock", path, ln, f"deny = {deny_raw or '3 (default)'}")
    else:
        a.passed(f"faillock deny={deny}", "faillock")
    ut_raw, ln2 = kv.get("unlock_time", ("", 0))
    ut = _to_int(ut_raw, 600)
    if ut != 0 and ut is not None and ut < int(a.cfg["unlock_time_min"]):
        a.add("PAM-044", "faillock", path, ln2, f"unlock_time = {ut_raw or '600 (default)'}")
    if "even_deny_root" not in kv:
        a.add("PAM-045", "faillock", path, 0, "even_deny_root not set")
    d, ln3 = kv.get("dir", ("", 0))
    if d and any(d.startswith(p.rstrip("/")) for p in ("/tmp", "/var/tmp", "/dev/shm")):
        a.add("PAM-046", "faillock", path, ln3, f"dir = {d}")
    if "local_users_only" in kv:
        a.add("FLK-002", "faillock", path, kv["local_users_only"][1], "local_users_only")
    if "audit" not in kv:
        a.add("PAM-047", "faillock", path, 0, "audit not set", severity="info")
    fi_raw, ln4 = kv.get("fail_interval", ("", 0))
    fi = _to_int(fi_raw)
    if fi is not None and fi < 900 and fi != 0:
        a.add("PAM-044", "faillock", path, ln4, f"fail_interval = {fi_raw}", severity="info",
              detail="Short fail_interval resets counters quickly.")
    return det

def analyze_pwhistory(a: Audit) -> Dict[str, Any]:
    path = "/etc/security/pwhistory.conf"
    txt = read_text_safe(a.tree.p(path))
    det: Dict[str, Any] = {"file": path, "present": txt is not None, "values": {}}
    if txt is None:
        return det
    kv = parse_kv_conf(txt)
    det["values"] = {k: v for k, (v, _) in kv.items()}
    r, ln = kv.get("remember", ("", 0))
    rv = _to_int(r)
    if rv is not None:
        a.facts["pwhistory_remember"] = rv
        if rv < int(a.cfg["remember_min"]):
            a.add("HIS-001", "pwhistory", path, ln, f"remember = {r}", severity="medium")
    return det

def analyze_securetty(a: Audit) -> None:
    path = "/etc/securetty"
    txt = read_text_safe(a.tree.p(path))
    if txt is None:
        return
    for i, ln in enumerate(txt.splitlines(), 1):
        t = ln.strip()
        if t.startswith("pts/") or t in ("pts", "ttyp0"):
            a.add("PAM-090", "securetty", path, i, t)

_LDAP_TLS_RE = re.compile(r"^\s*(ssl|tls_reqcert|uri|host|tls_checkpeer|start_tls)\s+(.+?)\s*$", re.I)

def analyze_ldap_clients(a: Audit) -> None:
    uses_ldap = any("pam_ldap" in r.modules() for r in a.resolved.values())
    cand = ["/etc/ldap.conf", "/etc/pam_ldap.conf", "/etc/nslcd.conf", "/etc/libnss-ldap.conf"]
    for extra in sorted(a.facts.get("ldap_configs", set())):
        if extra.startswith("/"):
            cand.append(extra)
    for path in cand:
        txt = read_text_safe(a.tree.p(path))
        if txt is None:
            continue
        vals: Dict[str, Tuple[str, int]] = {}
        for i, ln in enumerate(txt.splitlines(), 1):
            m = _LDAP_TLS_RE.match(ln.split("#", 1)[0])
            if m:
                vals[m.group(1).lower()] = (m.group(2).strip(), i)
        uri, uln = vals.get("uri", vals.get("host", ("", 0)))
        ssl_v = vals.get("ssl", ("", 0))[0].lower()
        stls = ssl_v in ("start_tls", "on", "yes") or vals.get("start_tls", ("", 0))[0].lower() == "yes"
        plain = uri and "ldaps://" not in uri.lower() and "ldapi://" not in uri.lower()
        if (plain or not uri) and not stls and (uses_ldap or "nslcd" in path):
            a.add("PAM-060", "ldap", path, uln, f"uri={uri or '?'} ssl={ssl_v or 'off'}")
        rc, rln = vals.get("tls_reqcert", ("", 0))
        if rc.lower() in ("never", "allow", "try"):
            a.add("PAM-063", "ldap", path, rln, f"tls_reqcert {rc}")
    for path in ("/etc/ldap/ldap.conf", "/etc/openldap/ldap.conf"):
        txt = read_text_safe(a.tree.p(path))
        if txt is None:
            continue
        for i, ln in enumerate(txt.splitlines(), 1):
            parts = ln.split("#", 1)[0].split()
            if len(parts) >= 2 and parts[0].upper() == "TLS_REQCERT" and \
                    parts[1].lower() in ("never", "allow", "try"):
                a.add("PAM-063", "ldap", path, i, ln.strip())

def analyze_sssd(a: Audit) -> None:
    path = "/etc/sssd/sssd.conf"
    texts: List[Tuple[str, str]] = []
    t = read_text_safe(a.tree.p(path))
    if t is not None:
        texts.append((path, t))
    d = a.tree.p("/etc/sssd/conf.d")
    if d.is_dir():
        try:
            for f in sorted(d.glob("*.conf")):
                tt = read_text_safe(f)
                if tt is not None:
                    texts.append((a.tree.rel(f), tt))
        except OSError:
            pass
    for fpath, txt in texts:
        ini = parse_ini(txt)
        for sec, kv in ini.items():
            if not sec.startswith("domain/"):
                continue
            idp = kv.get("id_provider", ("", 0))[0].lower()
            authp = kv.get("auth_provider", (idp, 0))[0].lower()
            if "ldap" not in (idp, authp):
                continue
            rc, ln = kv.get("ldap_tls_reqcert", ("hard", 0))
            if rc.lower() in ("never", "allow"):
                a.add("PAM-061", "sssd", fpath, ln, f"[{sec}] ldap_tls_reqcert = {rc}")
            uri, uln = kv.get("ldap_uri", ("", 0))
            stls = kv.get("ldap_id_use_start_tls", ("false", 0))[0].lower() == "true"
            if uri and "ldap://" in uri.lower() and not stls:
                a.add("PAM-061", "sssd", fpath, uln, f"[{sec}] ldap_uri = {uri} without start_tls")
            dis, dln = kv.get("ldap_auth_disable_tls_never_use_in_production", ("", 0))
            if dis.lower() == "true":
                a.add("PAM-061", "sssd", fpath, dln, f"[{sec}] TLS disabled for auth", severity="critical")

_DANGEROUS_ENV = ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH", "PERL5LIB",
                  "PYTHONSTARTUP", "BASH_ENV", "ENV", "GCONV_PATH")

def analyze_env(a: Audit) -> None:
    for path in ("/etc/security/pam_env.conf", "/etc/environment"):
        txt = read_text_safe(a.tree.p(path))
        if txt is None:
            continue
        for i, ln in enumerate(txt.splitlines(), 1):
            s = ln.split("#", 1)[0].strip()
            if not s:
                continue
            var = re.split(r"[\s=]", s, 1)[0].strip()
            if var.startswith("export "):
                var = var[7:].strip()
            if var in _DANGEROUS_ENV:
                a.add("ENV-001", "environment", path, i, s)
            elif var == "PATH":
                m = re.search(r"(?:=|DEFAULT=|OVERRIDE=)\"?([^\s\"]+)", s)
                pth = m.group(1) if m else ""
                parts = pth.split(":")
                if pth and (parts[0] in ("", ".") or any(p.startswith(("/tmp", "/home", "/var/tmp", "."))
                                                          for p in parts)):
                    a.add("ENV-001", "environment", path, i, s, severity="low",
                          detail="PATH contains relative or user-writable directories.")
