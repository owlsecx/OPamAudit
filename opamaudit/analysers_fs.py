from __future__ import annotations

from pathlib import Path
from typing import List, Set, Tuple
import glob
import stat

from .audit_context import Audit
from .pam_parser import module_name
from .tree_model import PamTree

# ═══════════════════════════════════════════════════════════════
# Analysers — filesystem
# ═══════════════════════════════════════════════════════════════


_SEC_LIB_GLOBS = ("/lib/security", "/lib64/security", "/usr/lib/security", "/usr/lib64/security",
                  "/lib/*-linux-gnu*/security", "/usr/lib/*-linux-gnu*/security",
                  "/usr/lib32/security", "/lib32/security")

def security_dirs(tree: PamTree) -> List[Path]:
    out: List[Path] = []
    for g in _SEC_LIB_GLOBS:
        try:
            for m in glob.glob(str(tree.p(g))):
                pm = Path(m)
                if pm.is_dir() and pm not in out:
                    out.append(pm)
        except OSError:
            continue
    return out

def analyze_permissions(a: Audit) -> None:
    targets: List[Path] = []
    for d in ("/etc/pam.d", "/etc/security"):
        p = a.tree.p(d)
        if p.is_dir():
            targets.append(p)
            try:
                for f in p.rglob("*"):
                    if f.is_file() or f.is_dir():
                        targets.append(f)
            except OSError:
                pass
    for f in ("/etc/login.defs", "/etc/pam.conf", "/etc/securetty", "/etc/sssd/sssd.conf"):
        p = a.tree.p(f)
        if p.exists():
            targets.append(p)
    for p in targets[:5000]:
        try:
            st = p.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode):
            continue
        mode = st.st_mode & 0o7777
        rel = a.tree.rel(p)
        if mode & 0o002 and not (p.is_dir() and mode & 0o1000):
            a.add("PAM-087", "perms", rel, 0, f"mode {oct(mode)} (world-writable)", severity="critical")
        elif mode & 0o020 and a.tree.is_live and st.st_gid != 0:
            a.add("PAM-087", "perms", rel, 0, f"mode {oct(mode)} gid={st.st_gid} (group-writable)")
        if a.tree.is_live and st.st_uid != 0:
            a.add("PAM-087", "perms", rel, 0, f"owner uid={st.st_uid} (not root)", severity="medium")
        if rel.endswith("sssd.conf") and mode & 0o077:
            a.add("PAM-087", "perms", rel, 0, f"mode {oct(mode)} — sssd.conf must be 0600",
                  severity="medium")

def analyze_unix_chkpwd(a: Audit) -> None:
    found = False
    for d in ("/sbin", "/usr/sbin", "/bin", "/usr/bin", "/usr/libexec", "/usr/lib/pam"):
        p = a.tree.p(d) / "unix_chkpwd"
        try:
            if not p.exists() or p.is_symlink():
                continue
            st = p.stat()
        except OSError:
            continue
        found = True
        mode = st.st_mode & 0o7777
        rel = a.tree.rel(p)
        if mode & 0o022:
            a.add("PAM-088", "unix_chkpwd", rel, 0, f"mode {oct(mode)} (writable by non-owner)")
        elif mode & 0o4000 and a.tree.is_live and st.st_uid == 0 and a.tree.has_common():
            a.add("PAM-088", "unix_chkpwd", rel, 0, f"mode {oct(mode)} setuid root (Debian expects sgid shadow)",
                  severity="medium")
        elif a.tree.is_live and st.st_uid != 0:
            a.add("PAM-088", "unix_chkpwd", rel, 0, f"owner uid={st.st_uid}")
        else:
            a.passed(f"unix_chkpwd mode {oct(mode)}", "unix_chkpwd")
        break
    if not found and a.facts.get("pam_unix_password") and \
            (a.tree.p("/sbin").exists() or a.tree.p("/usr/sbin").exists()):
        a.add("PAM-089", "unix_chkpwd", "/sbin/unix_chkpwd", 0, "not found")

def analyze_module_presence(a: Audit) -> None:
    dirs = security_dirs(a.tree)
    a.facts["security_dirs"] = [a.tree.rel(d) for d in dirs]
    if not dirs:
        return
    present: Set[str] = set()
    for d in dirs:
        try:
            for f in d.iterdir():
                present.add(module_name(f.name))
        except OSError:
            continue
    a.facts["modules_present"] = len(present)
    seen: Set[Tuple[str, int]] = set()
    for svc, res in a.resolved.items():
        for pl in res.all_lines():
            if not pl.module or pl.silent or (pl.file, pl.lineno) in seen:
                continue
            seen.add((pl.file, pl.lineno))
            if pl.module_path.startswith("/"):
                if not a.tree.p(pl.module_path).exists():
                    a.add_pl("PAM-057", svc, pl, detail=f"{pl.module_path} not found.")
            elif pl.module not in present:
                a.add_pl("PAM-057", svc, pl, detail=f"{pl.module}.so not in {', '.join(a.facts['security_dirs'])}.")
