from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import os

# ═══════════════════════════════════════════════════════════════
# PAM parser
# ═══════════════════════════════════════════════════════════════


PAM_TYPES: Tuple[str, ...] = ("auth", "account", "password", "session")
SIMPLE_CONTROLS: Tuple[str, ...] = ("required", "requisite", "sufficient", "optional",
                                    "include", "substack")
PAM_RETURN_VALUES: Tuple[str, ...] = (
    "success", "open_err", "symbol_err", "service_err", "system_err", "buf_err",
    "perm_denied", "auth_err", "cred_insufficient", "authinfo_unavail", "user_unknown",
    "maxtries", "new_authtok_reqd", "acct_expired", "session_err", "cred_unavail",
    "cred_expired", "cred_err", "no_module_data", "conv_err", "authtok_err",
    "authtok_recover_err", "authtok_lock_busy", "authtok_disable_aging", "try_again",
    "ignore", "abort", "authtok_expired", "module_unknown", "bad_item", "conv_again",
    "incomplete", "default",
)
PAM_ACTIONS: Tuple[str, ...] = ("ignore", "bad", "die", "ok", "done", "reset")

# Semantics of the simple keywords expressed as bracket maps (pam.conf(5)).
_SIMPLE_MAP: Dict[str, Dict[str, str]] = {
    "required":   {"success": "ok", "new_authtok_reqd": "ok", "ignore": "ignore", "default": "bad"},
    "requisite":  {"success": "ok", "new_authtok_reqd": "ok", "ignore": "ignore", "default": "die"},
    "sufficient": {"success": "done", "new_authtok_reqd": "done", "default": "ignore"},
    "optional":   {"success": "ok", "new_authtok_reqd": "ok", "default": "ignore"},
}

KNOWN_MODULES: Set[str] = {
    "pam_access", "pam_cap", "pam_debug", "pam_deny", "pam_echo", "pam_env", "pam_exec",
    "pam_faildelay", "pam_faillock", "pam_filter", "pam_ftp", "pam_group", "pam_issue",
    "pam_keyinit", "pam_lastlog", "pam_limits", "pam_listfile", "pam_localuser",
    "pam_loginuid", "pam_mail", "pam_mkhomedir", "pam_motd", "pam_namespace", "pam_nologin",
    "pam_permit", "pam_pwhistory", "pam_rhosts", "pam_rootok", "pam_securetty",
    "pam_selinux", "pam_sepermit", "pam_setquota", "pam_shells", "pam_stress",
    "pam_succeed_if", "pam_tally", "pam_tally2", "pam_time", "pam_timestamp", "pam_tty_audit",
    "pam_umask", "pam_unix", "pam_userdb", "pam_usertype", "pam_warn", "pam_wheel",
    "pam_xauth", "pam_pwquality", "pam_cracklib", "pam_passwdqc", "pam_systemd",
    "pam_systemd_home", "pam_systemd_loadkey", "pam_sss", "pam_sss_gss", "pam_ldap",
    "pam_krb5", "pam_winbind", "pam_gnome_keyring", "pam_kwallet5", "pam_kwallet",
    "pam_fprintd", "pam_u2f", "pam_yubico", "pam_google_authenticator", "pam_oath",
    "pam_radius_auth", "pam_tacplus", "pam_pkcs11", "pam_ecryptfs", "pam_mount",
    "pam_fscrypt", "pam_snapper", "pam_console", "pam_postgresok", "pam_chauthtok",
    "pam_lastlog2", "pam_wtmpdb", "pam_ssh_agent_auth", "pam_duo", "pam_sssd",
    "pam_apparmor", "pam_cgfs", "pam_ck_connector", "pam_elogind", "pam_gdm",
    "pam_unix2", "pam_mysql", "pam_pgsql", "pam_script", "pam_python", "pam_python3",
    "pam_perl", "pam_lua", "pam_extrausers", "pam_rundir", "pam_namespace_helper",
    "pam_access2", "pam_freerdp", "pam_userpass", "pam_tty_audit2",
}
CREDENTIAL_MODULES: Set[str] = {
    "pam_unix", "pam_unix2", "pam_sss", "pam_sss_gss", "pam_ldap", "pam_krb5", "pam_winbind",
    "pam_userdb", "pam_systemd_home", "pam_fprintd", "pam_u2f", "pam_yubico",
    "pam_google_authenticator", "pam_oath", "pam_radius_auth", "pam_tacplus", "pam_pkcs11",
    "pam_extrausers", "pam_mysql", "pam_pgsql", "pam_duo", "pam_ssh_agent_auth",
    "pam_rootok", "pam_wheel", "pam_tally2", "pam_tally", "pam_securetty", "pam_access",
    "pam_listfile", "pam_nologin", "pam_time", "pam_shells", "pam_usertype",
}
SCRIPT_MODULES: Set[str] = {"pam_python", "pam_python3", "pam_script", "pam_perl", "pam_lua"}
DIRECTORY_MODULES: Set[str] = {"pam_ldap", "pam_sss", "pam_sss_gss", "pam_winbind", "pam_krb5"}
QUALITY_MODULES: Set[str] = {"pam_pwquality", "pam_cracklib", "pam_passwdqc"}
STRONG_HASHES: Tuple[str, ...] = ("sha512", "yescrypt", "gost_yescrypt", "blowfish", "sha256")
WEAK_HASHES: Tuple[str, ...] = ("md5", "bigcrypt", "des")
SU_FAMILY: Set[str] = {"su", "su-l", "runuser", "runuser-l", "chfn", "chsh", "chage",
                       "newusers", "passwd", "chpasswd", "sudo-i", "polkit-1", "usermod",
                       "useradd", "userdel", "groupadd", "groupmod", "groupdel", "shadow"}
LOGIN_SERVICES: Set[str] = {"login", "sshd", "gdm-password", "lightdm", "sddm", "xrdp-sesman",
                            "vsftpd", "cockpit", "remote", "su", "sudo", "su-l", "systemd-user",
                            "kde", "xscreensaver", "gdm-autologin", "lxdm", "slim", "xdm"}
USER_WRITABLE_PREFIXES: Tuple[str, ...] = ("/tmp/", "/var/tmp/", "/dev/shm/", "/home/",
                                           "/run/user/", "/var/crash/", "/root/")

class PamLine:
    """A single parsed line of a PAM service file."""
    __slots__ = ("file", "lineno", "raw", "ptype", "silent", "control", "cmap", "module",
                 "module_path", "args", "service", "error", "target", "children", "via")

    def __init__(self, file: str, lineno: int, raw: str) -> None:
        self.file = file
        self.lineno = lineno
        self.raw = raw
        self.ptype = ""
        self.silent = False
        self.control = ""
        self.cmap: Dict[str, str] = {}
        self.module = ""
        self.module_path = ""
        self.args: List[str] = []
        self.service = ""
        self.error = ""
        self.target = ""
        self.children: List["PamLine"] = []
        self.via: List[str] = []

    # ── helpers ──
    def arg(self, name: str) -> Optional[str]:
        """Return value for name=value args, '' for bare flag, None if absent."""
        for a in self.args:
            if a == name:
                return ""
            if a.startswith(name + "="):
                return a.split("=", 1)[1]
        return None

    def has(self, name: str) -> bool:
        return self.arg(name) is not None

    def int_arg(self, name: str) -> Optional[int]:
        v = self.arg(name)
        if v is None or v == "":
            return None
        try:
            return int(v.strip(), 0)
        except ValueError:
            return None

    def control_str(self) -> str:
        if self.cmap and not self.control:
            return "[" + " ".join(k + "=" + v for k, v in self.cmap.items()) + "]"
        return self.control

    def action_for(self, result: str) -> str:
        m = self.cmap if self.cmap else _SIMPLE_MAP.get(self.control, {})
        if result in m:
            return m[result]
        return m.get("default", "ignore" if self.control in ("optional", "sufficient") else "bad")

    def is_success_shortcut(self) -> bool:
        return self.action_for("success") == "done"

    def location(self) -> str:
        return f"{self.file}:{self.lineno}"

    def short(self) -> str:
        t = ("-" if self.silent else "") + self.ptype
        return f"{t:<9} {self.control_str():<28} {self.module_path} {' '.join(self.args)}".rstrip()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file": self.file, "line": self.lineno, "type": self.ptype, "silent": self.silent,
            "control": self.control_str(), "module": self.module, "path": self.module_path,
            "args": list(self.args), "target": self.target, "error": self.error,
            "via": list(self.via), "children": [c.to_dict() for c in self.children],
        }

def _join_continuations(text: str) -> List[Tuple[int, str]]:
    """Merge backslash-continued lines, keep starting line numbers."""
    out: List[Tuple[int, str]] = []
    buf = ""
    start = 0
    for i, ln in enumerate(text.splitlines(), 1):
        if not buf:
            start = i
        if ln.endswith("\\"):
            buf += ln[:-1] + " "
            continue
        buf += ln
        out.append((start, buf))
        buf = ""
    if buf:
        out.append((start, buf))
    return out

def _strip_comment(s: str) -> str:
    """Remove '#' comments outside of square brackets."""
    depth = 0
    for i, ch in enumerate(s):
        if ch == "[":
            depth += 1
        elif ch == "]" and depth:
            depth -= 1
        elif ch == "#" and depth == 0:
            return s[:i]
    return s

def tokenize_pam(s: str) -> Tuple[List[str], str]:
    """Split a PAM line into tokens honouring [ ... ] groups (with \\] escapes)."""
    toks: List[str] = []
    i, n = 0, len(s)
    problem = ""
    while i < n:
        ch = s[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "[":
            j = i + 1
            buf = []
            closed = False
            while j < n:
                if s[j] == "\\" and j + 1 < n and s[j + 1] in "[]":
                    buf.append(s[j + 1]); j += 2; continue
                if s[j] == "]":
                    closed = True; j += 1; break
                buf.append(s[j]); j += 1
            if not closed:
                problem = "unbalanced '['"
            toks.append("[" + "".join(buf) + "]")
            i = j
            continue
        j = i
        while j < n and not s[j].isspace():
            j += 1
        toks.append(s[i:j])
        i = j
    return toks, problem

def parse_bracket_control(tok: str) -> Tuple[Dict[str, str], str]:
    body = tok.strip()[1:-1]
    cmap: Dict[str, str] = {}
    problem = ""
    for part in body.split():
        if "=" not in part:
            problem = f"bad control element '{part}'"
            continue
        k, v = part.split("=", 1)
        k, v = k.strip().lower(), v.strip().lower()
        if k not in PAM_RETURN_VALUES:
            problem = f"unknown return value '{k}'"
        if v not in PAM_ACTIONS and not v.isdigit():
            problem = f"unknown action '{v}'"
        cmap[k] = v
    if not cmap:
        problem = problem or "empty control"
    return cmap, problem

def module_name(path: str) -> str:
    base = os.path.basename(path.strip())
    if base.endswith(".so"):
        base = base[:-3]
    return base.lower()

def parse_pam_text(text: str, file: str, legacy: bool = False) -> List[PamLine]:
    """Parse a pam.d service file (or legacy pam.conf when legacy=True). Never raises."""
    lines: List[PamLine] = []
    for lineno, raw in _join_continuations(text):
        body = _strip_comment(raw).strip()
        if not body:
            continue
        pl = PamLine(file, lineno, raw.strip())
        try:
            if body.startswith("@include"):
                parts = body.split(None, 1)
                pl.ptype = "*"
                pl.control = "@include"
                pl.target = parts[1].strip() if len(parts) > 1 else ""
                if not pl.target:
                    pl.error = "@include without target"
                lines.append(pl)
                continue
            toks, problem = tokenize_pam(body)
            if legacy:
                if not toks:
                    continue
                pl.service = toks[0].lower()
                toks = toks[1:]
            if problem:
                pl.error = problem
            if len(toks) < 2:
                pl.error = pl.error or "too few fields"
                lines.append(pl)
                continue
            t = toks[0].lower()
            if t.startswith("-"):
                pl.silent = True
                t = t[1:]
            pl.ptype = t
            if t not in PAM_TYPES:
                pl.error = pl.error or f"unknown type '{toks[0]}'"
            ctl = toks[1]
            if ctl.startswith("["):
                pl.cmap, prob = parse_bracket_control(ctl)
                if prob:
                    pl.error = pl.error or prob
            else:
                pl.control = ctl.lower()
                if pl.control not in SIMPLE_CONTROLS:
                    pl.error = pl.error or f"unknown control '{ctl}'"
            if pl.control in ("include", "substack"):
                if len(toks) < 3:
                    pl.error = pl.error or f"{pl.control} without target"
                else:
                    pl.target = toks[2]
                    pl.args = toks[3:]
            else:
                if len(toks) < 3:
                    pl.error = pl.error or "missing module"
                else:
                    pl.module_path = toks[2]
                    pl.module = module_name(toks[2])
                    pl.args = [a[1:-1] if a.startswith("[") and a.endswith("]") else a
                               for a in toks[3:]]
        except Exception as e:  # tolerant: never crash on a line
            pl.error = f"parser exception: {e}"
        lines.append(pl)
    return lines

def read_text_safe(path: Path, limit: int = 2_000_000) -> Optional[str]:
    try:
        if not path.is_file():
            return None
        with open(path, "rb") as f:
            data = f.read(limit)
        return data.decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return None
