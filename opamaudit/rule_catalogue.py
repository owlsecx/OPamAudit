from __future__ import annotations

from typing import Dict

# ═══════════════════════════════════════════════════════════════
# Rule catalogue (CWE / ATT&CK / CIS / NIST)
# ═══════════════════════════════════════════════════════════════


RULES: Dict[str, Dict[str, str]] = {}

def _rule(rid: str, severity: str, category: str, title: str, cwe: str, mitre: str,
          cis: str, nist: str, why: str, fix: str) -> None:
    RULES[rid] = {
        "id": rid, "severity": severity, "category": category, "title": title,
        "cwe": cwe, "mitre": mitre, "cis": cis, "nist": nist,
        "why": " ".join(why.split()), "fix": " ".join(fix.split()),
    }

_T_PAM   = "T1556.003 Modify Authentication Process: Pluggable Authentication Modules"
_T_VALID = "T1078 Valid Accounts"
_T_BRUTE = "T1110 Brute Force"
_T_GUESS = "T1110.001 Password Guessing"
_T_CRACK = "T1110.002 Password Cracking"
_T_SPRAY = "T1110.003 Password Spraying"
_T_PRIV  = "T1548 Abuse Elevation Control Mechanism"
_T_SNIFF = "T1040 Network Sniffing"
_T_HIJ   = "T1574 Hijack Execution Flow"
_T_LOGS  = "T1552 Unsecured Credentials"
_T_PERS  = "T1543 Create or Modify System Process"

# ── authentication: empty passwords / bypass ──────────────────
_rule("PAM-001", "high", "auth", "nullok permits empty passwords in auth stack",
      "CWE-258", _T_VALID, "CIS 5.3.3.4.1", "IA-5(1)",
      """pam_unix with 'nullok' accepts accounts whose shadow hash field is empty. Any account
      with a blank password (service, test or freshly created accounts) can then log in
      without credentials through this service.""",
      """Remove 'nullok' from every pam_unix auth line and lock accounts without a password
      (passwd -l USER). On Debian edit /etc/pam.d/common-auth or use pam-auth-update.""")
_rule("PAM-002", "medium", "password", "nullok in password stack allows blank-password changes",
      "CWE-258", _T_VALID, "CIS 5.3.3.4.1", "IA-5(1)",
      """'nullok' on the password stack lets a user with an empty password change it without
      providing an old one and signals blank passwords are tolerated by policy.""",
      """Drop 'nullok' from pam_unix password lines; enforce a non-empty password for every
      interactive account.""")
_rule("PAM-003", "medium", "auth", "nullok_secure allows empty passwords on 'secure' TTYs",
      "CWE-258", _T_VALID, "CIS 5.3.3.4.1", "IA-5(1)",
      """'nullok_secure' (Debian patch, removed upstream) still accepts blank passwords on any
      terminal listed in /etc/securetty, which often includes virtual consoles and serial lines.""",
      """Replace 'nullok_secure' with no null option at all; remove blank passwords from shadow.""")
_rule("PAM-004", "critical", "auth", "Auth stack is fail-open (simulated bypass)",
      "CWE-287", _T_PAM, "CIS 5.3.2", "IA-2, AC-3",
      """The OPamAudit state-machine simulator evaluated this service's auth stack with every
      credential-checking module FAILING and the stack still returned PAM_SUCCESS. Any user
      can authenticate with a wrong password.""",
      """Ensure the stack terminates with 'auth requisite pam_deny.so' after the credential
      jump, or make the credential module 'required'. Remove pam_permit / sufficient
      shortcuts that do not verify credentials.""")
_rule("PAM-005", "critical", "auth", "pam_permit used as a sufficient/success shortcut in auth",
      "CWE-287", _T_PAM, "CIS 5.3.2", "IA-2",
      """pam_permit always returns PAM_SUCCESS. Used with 'sufficient' or a control that maps
      success to 'done' in the auth stack it authenticates anyone, bypassing all modules
      below it. A classic PAM backdoor pattern.""",
      """Remove the pam_permit line or move it to the very end behind 'auth requisite
      pam_deny.so' (the Debian common-auth idiom).""")
_rule("PAM-006", "high", "account", "Account stack cannot deny access (simulated)",
      "CWE-285", _T_VALID, "CIS 5.3.2", "AC-2, AC-3",
      """The account stack still returned PAM_SUCCESS when all account-validation modules
      reported failure: expired, locked or disallowed accounts would be admitted.""",
      """Make pam_unix (or pam_sss/pam_ldap) 'required' in account, or follow the jump idiom
      with 'account requisite pam_deny.so'.""")
_rule("PAM-007", "high", "account", "pam_permit grants account/password/session unconditionally",
      "CWE-285", _T_PAM, "CIS 5.3.2", "AC-3",
      """pam_permit with 'sufficient' in account or password short-circuits expiry and lock
      checks, or lets a password change succeed without the policy modules below.""",
      """Remove the pam_permit 'sufficient' line; only keep 'required pam_permit.so' as the
      final fallthrough after a requisite pam_deny.""")
_rule("PAM-008", "medium", "auth", "No terminating pam_deny after a success-jump",
      "CWE-636", _T_PAM, "CIS 5.3.2", "AC-3",
      """The stack uses [success=N default=ignore] jumps but has no pam_deny to catch the
      fall-through path. Correctness then depends entirely on implicit PAM defaults.""",
      """Add 'requisite pam_deny.so' directly after the last success-jump module.""")
_rule("PAM-009", "low", "auth", "pam_deny is ineffective (optional/sufficient control)",
      "CWE-670", _T_PAM, "", "AC-3",
      """pam_deny always fails; with 'optional' or 'sufficient' its failure is ignored so the
      line performs no protection while looking like a safeguard.""",
      """Use 'requisite' or 'required' for pam_deny lines.""")
_rule("PAM-010", "high", "auth", "pam_rootok 'sufficient' outside su-family service",
      "CWE-269", _T_PRIV, "", "AC-6",
      """pam_rootok returns success for uid 0. Outside su/chfn/chsh/runuser it is unexpected;
      in sudo, sshd or login it may hide a policy shortcut or backdoor.""",
      """Remove pam_rootok from this service unless the vendor default ships it.""")
_rule("PAM-011", "medium", "auth", "pam_succeed_if used as 'sufficient' authentication",
      "CWE-863", _T_PAM, "", "IA-2",
      """pam_succeed_if only tests account attributes (uid, group, shell). As 'sufficient' in
      auth it authenticates users matching the condition without any credential.""",
      """Use pam_succeed_if only with 'requisite'/'required' or [default=...] skip logic; never
      as a sufficient authenticator.""")
_rule("PAM-012", "medium", "auth", "pam_listfile/pam_access fails open (onerr=succeed)",
      "CWE-636", _T_PAM, "", "AC-3",
      """With onerr=succeed a missing or unreadable list file makes the access check pass.
      Deleting or corrupting the file disables the restriction.""",
      """Use onerr=fail with pam_listfile and protect the list file (root:root 0644).""")
_rule("PAM-013", "medium", "auth", "Bracketed control maps default/failure to ok/done",
      "CWE-636", _T_PAM, "", "AC-3",
      """A control like [default=ok] or [auth_err=done] converts module failures into success
      for the stack, which can silently turn a credential check into a no-op.""",
      """Map failures to 'bad', 'die' or 'ignore' — never to 'ok' or 'done'.""")
# ── password hashing / complexity ─────────────────────────────
_rule("PAM-020", "high", "password", "pam_unix password uses weak or legacy hash",
      "CWE-916", _T_CRACK, "CIS 5.3.3.4.3", "IA-5(1)(c)",
      """pam_unix is configured with md5, bigcrypt or DES (no algorithm option). Hashes from
      /etc/shadow can be cracked orders of magnitude faster than SHA-512 or yescrypt.""",
      """Use 'sha512' (with rounds>=65536) or 'yescrypt' on the pam_unix password line and
      ENCRYPT_METHOD SHA512/YESCRYPT in /etc/login.defs; force a password reset.""")
_rule("PAM-021", "medium", "password", "pam_unix password has no explicit strong hash option",
      "CWE-916", _T_CRACK, "CIS 5.3.3.4.3", "IA-5(1)(c)",
      """No sha512/yescrypt/gost_yescrypt/blowfish option was set; the algorithm silently
      falls back to ENCRYPT_METHOD in login.defs or, on old systems, to DES/MD5.""",
      """Add 'yescrypt' or 'sha512' explicitly to the pam_unix password line.""")
_rule("PAM-022", "low", "password", "pam_unix hashing rounds below baseline",
      "CWE-916", _T_CRACK, "", "IA-5(1)(c)",
      """An explicit rounds= value lower than the configured baseline weakens resistance to
      offline cracking of shadow hashes.""",
      """Use rounds=65536 or higher for sha512 (yescrypt cost 5+).""")
_rule("PAM-023", "medium", "password", "No password-quality module (pwquality/cracklib/passwdqc)",
      "CWE-521", _T_GUESS, "CIS 5.3.3.2", "IA-5(1)(a)",
      """The password stack contains no complexity enforcement module, so users can set
      trivial or dictionary passwords.""",
      """Add 'password requisite pam_pwquality.so retry=3' before pam_unix and configure
      /etc/security/pwquality.conf (minlen=14, minclass=4, dictcheck=1).""")
_rule("PAM-024", "low", "password", "pam_unix without obscure/minlen and no quality module",
      "CWE-521", _T_GUESS, "", "IA-5(1)(a)",
      """Without pam_pwquality the only built-in checks are pam_unix 'obscure' and 'minlen';
      neither is present, so no complexity check happens at all.""",
      """Add pam_pwquality, or at minimum 'obscure minlen=14' to pam_unix.""")
_rule("PAM-025", "medium", "password", "Minimum password length below baseline",
      "CWE-521", _T_GUESS, "CIS 5.3.3.2.2", "IA-5(1)(a)",
      """The configured minimum password length is below the baseline (NIST SP 800-63B and
      CIS recommend 14+ for single-factor memorised secrets on servers).""",
      """Set minlen=14 (or higher) in pwquality.conf or on the module line.""")
_rule("PAM-026", "low", "password", "Quality module not followed by use_authtok",
      "CWE-693", _T_GUESS, "CIS 5.3.3.4.4", "IA-5(1)",
      """When pam_pwquality/cracklib vets a new password, pam_unix must reuse it with
      'use_authtok'; otherwise pam_unix may prompt again and store an unchecked password.""",
      """Append 'use_authtok' to the pam_unix (and pam_pwhistory) password line.""")
_rule("PAM-027", "medium", "password", "No password history (remember / pam_pwhistory)",
      "CWE-262", _T_GUESS, "CIS 5.3.3.3.1", "IA-5(1)(e)",
      """Neither pam_pwhistory nor pam_unix 'remember=' is configured, so users can cycle back
      to a previously compromised password immediately.""",
      """Add 'password requisite pam_pwhistory.so remember=24 enforce_for_root use_authtok'
      before pam_unix.""")
_rule("PAM-028", "medium", "password", "Password history depth below baseline (remember)",
      "CWE-262", _T_GUESS, "CIS 5.3.3.3.1", "IA-5(1)(e)",
      """remember=0 disables history; small values let users rotate through a handful of
      passwords.""",
      """Use remember=24 (CIS) or at least the configured minimum.""")
_rule("PAM-029", "low", "password", "Quality/history module without enforce_for_root",
      "CWE-521", _T_GUESS, "CIS 5.3.3.2.7", "IA-5(1)",
      """Root can bypass the policy (warnings only). Administrators then often set weak
      root passwords.""",
      """Add 'enforce_for_root' to the module line or pwquality.conf / pwhistory.conf.""")
_rule("PAM-030", "medium", "password", "pam_unix 'broken_shadow' tolerates unreadable shadow",
      "CWE-754", _T_VALID, "", "IA-5",
      """'broken_shadow' ignores errors reading shadow entries in account management, so a
      corrupted or missing shadow entry no longer blocks the account.""",
      """Remove 'broken_shadow' and fix shadow consistency (pwck).""")
# ── lockout ───────────────────────────────────────────────────
_rule("PAM-040", "high", "lockout", "No account lockout (pam_faillock / pam_tally2) in auth",
      "CWE-307", _T_BRUTE, "CIS 5.3.3.1", "AC-7",
      """No failed-login lockout module protects this authentication stack, allowing
      unlimited online password guessing.""",
      """Add 'auth required pam_faillock.so preauth' before and 'auth [default=die]
      pam_faillock.so authfail' after pam_unix, plus 'account required pam_faillock.so'.""")
_rule("PAM-041", "low", "lockout", "pam_tally2 / pam_tally is deprecated",
      "CWE-1104", _T_BRUTE, "CIS 5.3.3.1", "AC-7",
      """pam_tally/pam_tally2 were removed from Linux-PAM 1.5.0. On a modern system the line
      is skipped or breaks login, silently removing lockout.""",
      """Migrate to pam_faillock and /etc/security/faillock.conf.""")
_rule("PAM-042", "medium", "lockout", "faillock stack incomplete (preauth/authfail/account)",
      "CWE-307", _T_BRUTE, "CIS 5.3.3.1", "AC-7",
      """pam_faillock needs 'preauth' before the credential module, 'authfail' after it and
      an account entry to reset counters. Missing parts mean failures are not counted or
      locked accounts are still admitted.""",
      """Follow the pam_faillock(8) example stack exactly.""")
_rule("PAM-043", "medium", "lockout", "Lockout threshold disabled or too permissive (deny)",
      "CWE-307", _T_BRUTE, "CIS 5.3.3.1.1", "AC-7",
      """deny=0 disables locking; a high deny value allows many guesses per lockout window.""",
      """Set deny=5 (or lower) in /etc/security/faillock.conf.""")
_rule("PAM-044", "low", "lockout", "Lockout unlock_time too short",
      "CWE-307", _T_SPRAY, "CIS 5.3.3.1.2", "AC-7",
      """A short unlock_time lets an attacker resume guessing quickly, enabling slow
      spraying.""",
      """Set unlock_time=900 or higher (0 = until admin unlock).""")
_rule("PAM-045", "low", "lockout", "Root is exempt from lockout (no even_deny_root)",
      "CWE-307", _T_BRUTE, "CIS 5.3.3.1.3", "AC-7",
      """Without even_deny_root the root account can be brute forced indefinitely on
      services that allow root login.""",
      """Add even_deny_root and root_unlock_time=60 to faillock.conf.""")
_rule("PAM-046", "medium", "lockout", "faillock tally directory is volatile or world-writable",
      "CWE-379", _T_BRUTE, "", "AC-7",
      """A tally dir in /tmp (or world-writable) lets users delete their own failure records
      or the records vanish on reboot.""",
      """Use the default dir=/var/run/faillock (root-owned 0755).""")
_rule("PAM-047", "low", "lockout", "faillock 'silent'/'audit' tuning missing",
      "CWE-778", _T_BRUTE, "", "AU-2",
      """'audit' logs the user name of non-existent accounts in failures, aiding detection of
      enumeration; it is not enabled.""",
      """Consider 'audit' in faillock.conf for SIEM correlation.""")
_rule("PAM-048", "low", "lockout", "No login failure delay (pam_faildelay/nodelay)",
      "CWE-307", _T_BRUTE, "", "AC-7",
      """'nodelay' on pam_unix removes the ~2s delay after a failed attempt, speeding up
      online guessing.""",
      """Remove 'nodelay'; add 'auth optional pam_faildelay.so delay=4000000'.""")
# ── code execution / environment ──────────────────────────────
_rule("PAM-050", "high", "exec", "pam_env user_readenv=1 reads ~/.pam_environment",
      "CWE-15", _T_HIJ, "", "CM-6",
      """Users can inject environment variables (LD_PRELOAD-adjacent, PATH, proxy settings)
      into privileged sessions; CVE-2010-4708 class issues stem from this option.""",
      """Set user_readenv=0 (default since Linux-PAM 1.4) or remove the option.""")
_rule("PAM-051", "high", "exec", "pam_exec runs an external program",
      "CWE-78", _T_PAM, "", "CM-7",
      """pam_exec executes a program during authentication — often with root privileges and
      with 'expose_authtok' even receiving the cleartext password. A common persistence and
      credential-harvesting technique.""",
      """Verify the script's purpose, owner (root), permissions (0700) and location; remove
      expose_authtok unless strictly required.""")
_rule("PAM-052", "critical", "exec", "pam_exec program lives in a user-writable location",
      "CWE-427", _T_PAM, "", "CM-7, AC-6",
      """The executed program is in /tmp, /var/tmp, /dev/shm or a home directory. Any local
      user able to write there gains code execution as root during the next login.""",
      """Move the program to a root-owned directory (/usr/local/sbin) or remove the line.""")
_rule("PAM-053", "high", "exec", "pam_exec with expose_authtok passes cleartext passwords",
      "CWE-522", _T_LOGS, "", "IA-5(1)",
      """expose_authtok writes the user's password to the program's stdin. Combined with a
      logging or network script this is a credential stealer.""",
      """Remove expose_authtok and review the script.""")
_rule("PAM-054", "high", "exec", "Scripting PAM module (pam_python/pam_script/pam_perl)",
      "CWE-94", _T_PAM, "", "CM-7",
      """Interpreter-backed PAM modules execute arbitrary scripts in the authenticating
      process. They are rarely legitimate on hardened hosts and are popular backdoors.""",
      """Remove the module or review the referenced script and its permissions.""")
_rule("PAM-055", "high", "exec", "Module loaded from non-standard absolute path",
      "CWE-426", _T_PAM, "", "CM-7",
      """PAM modules should be loaded from the system security directory. An absolute path to
      /tmp, /opt, /home or similar is a strong indicator of a rogue module.""",
      """Use the bare module name and confirm the library's package ownership (dpkg -S / rpm
      -qf).""")
_rule("PAM-056", "low", "exec", "Unknown / third-party PAM module",
      "CWE-1357", _T_PAM, "", "CM-7, SA-12",
      """The module is not part of Linux-PAM or a well-known distribution package. Verify
      its provenance and integrity.""",
      """Confirm the module belongs to a trusted package; remove if unexplained.""")
_rule("PAM-057", "medium", "exec", "Referenced module missing in collected tree",
      "CWE-1188", _T_PAM, "", "CM-6",
      """A non-optional module is not present in any security library directory of the
      collected tree. Depending on control flags this either locks users out or the line
      is silently skipped.""",
      """Install the module or remove the line; prefix optional lines with '-'.""")
# ── directory services ───────────────────────────────────────
_rule("PAM-060", "high", "directory", "pam_ldap / nslcd without TLS",
      "CWE-319", _T_SNIFF, "", "SC-8, IA-2",
      """LDAP binds carry user passwords. Without ssl on / start_tls / ldaps:// they travel in
      cleartext and can be sniffed or relayed.""",
      """Use ldaps:// URIs or 'ssl start_tls' and 'tls_reqcert demand'.""")
_rule("PAM-061", "high", "directory", "SSSD LDAP TLS validation disabled or plaintext URI",
      "CWE-295", _T_SNIFF, "", "SC-8, SC-23",
      """ldap_tls_reqcert=never/allow, ldap_auth_disable_tls_never_use_in_production or a
      plain ldap:// URI without ldap_id_use_start_tls exposes credentials to MITM.""",
      """Set ldap_tls_reqcert = demand and use ldaps:// or ldap_id_use_start_tls = true.""")
_rule("PAM-062", "medium", "directory", "pam_sss / pam_ldap auth without local fallback deny",
      "CWE-636", _T_PAM, "", "AC-3",
      """A 'sufficient' directory module followed by nothing but pam_permit relies entirely
      on remote availability; review fallback logic.""",
      """Ensure the stack ends with pam_deny after directory modules.""")
_rule("PAM-063", "medium", "directory", "LDAP client tls_reqcert disabled",
      "CWE-295", _T_SNIFF, "", "SC-23",
      """TLS_REQCERT never/allow in ldap.conf disables certificate validation for every
      OpenLDAP client including pam_ldap.""",
      """Set TLS_REQCERT demand and provide TLS_CACERT.""")
# ── su / privilege ────────────────────────────────────────────
_rule("PAM-070", "medium", "privilege", "su not restricted with pam_wheel",
      "CWE-269", _T_PRIV, "CIS 5.2.7", "AC-6(1)",
      """Any local user who knows (or guesses) the root password can use su. CIS requires
      restricting su to a dedicated, empty group.""",
      """Add 'auth required pam_wheel.so use_uid group=sugroup' and keep the group empty.""")
_rule("PAM-071", "critical", "privilege", "pam_wheel 'trust' grants passwordless su",
      "CWE-306", _T_PRIV, "CIS 5.2.7", "AC-6, IA-2",
      """pam_wheel trust (often with 'sufficient') lets wheel members become root without any
      password. A compromised wheel account becomes root instantly.""",
      """Remove 'trust' and the sufficient control; require authentication.""")
_rule("PAM-072", "low", "privilege", "pam_wheel without use_uid",
      "CWE-269", _T_PRIV, "CIS 5.2.7", "AC-6",
      """Without use_uid pam_wheel checks the login name (getlogin), which can be wrong under
      nested su or scripted sessions.""",
      """Add 'use_uid'.""")
_rule("PAM-073", "medium", "privilege", "pam_wheel ineffective (optional or commented)",
      "CWE-670", _T_PRIV, "CIS 5.2.7", "AC-6",
      """pam_wheel with 'optional' never denies anything; the su restriction is cosmetic.""",
      """Use 'required' (or 'requisite').""")
# ── info leakage / misc ──────────────────────────────────────
_rule("PAM-080", "low", "logging", "debug flag enabled on PAM module",
      "CWE-532", _T_LOGS, "", "AU-9, SI-11",
      """'debug' makes modules log verbose internals to syslog; some (pam_ldap, pam_krb5,
      pam_exec) leak user names, server answers or even tokens.""",
      """Remove 'debug' in production.""")
_rule("PAM-081", "medium", "structure", "Service bypasses common-* includes",
      "CWE-1188", _T_PAM, "CIS 5.3", "CM-6",
      """On Debian-family systems the common-* files carry the hardened policy (lockout,
      quality, hashing). This service defines its own stack for the type without including
      the common file, so central hardening never reaches it.""",
      """Replace the private lines with '@include common-<type>' or audit them independently.""")
_rule("PAM-082", "medium", "structure", "Include / substack target missing",
      "CWE-755", _T_PAM, "", "CM-6",
      """The referenced file does not exist. Linux-PAM treats this as a module load error —
      usually locking users out, occasionally skipping policy.""",
      """Create the referenced file or fix the include name.""")
_rule("PAM-083", "medium", "structure", "Include loop detected",
      "CWE-674", _T_PAM, "", "CM-6",
      """Two or more files include each other. Linux-PAM limits depth and will fail the stack.""",
      """Break the include cycle.""")
_rule("PAM-084", "low", "structure", "Malformed or unparsable PAM line",
      "CWE-1286", _T_PAM, "", "CM-6",
      """The line could not be parsed (unknown type, missing module, unbalanced brackets).
      Linux-PAM logs and skips such lines, which may drop intended protections.""",
      """Fix the syntax: TYPE CONTROL MODULE [ARGS].""")
_rule("PAM-085", "high", "structure", "/etc/pam.d/other is not deny-by-default",
      "CWE-276", _T_PAM, "CIS 5.3", "AC-3, CM-7",
      """'other' handles every service without its own file. If it does not deny (pam_deny
      or pam_warn+pam_deny) unknown services may authenticate permissively.""",
      """Use: auth required pam_deny.so / account required pam_deny.so / password required
      pam_deny.so / session required pam_deny.so (each optionally preceded by pam_warn).""")
_rule("PAM-086", "info", "structure", "Service has an empty stack for a management group",
      "CWE-1188", _T_PAM, "", "CM-6",
      """No module is configured for this type; Linux-PAM falls back to 'other' or denies.""",
      """Document the intent or include the common file.""")
_rule("PAM-087", "high", "perms", "PAM configuration file writable by non-root",
      "CWE-732", _T_PAM, "CIS 5.3", "AC-3, CM-5",
      """A group/world-writable PAM file lets local users rewrite authentication policy
      (instant root via pam_permit).""",
      """chown root:root and chmod 0644 every file under /etc/pam.d and /etc/security.""")
_rule("PAM-088", "critical", "perms", "unix_chkpwd helper writable or abnormal",
      "CWE-732", _T_PRIV, "", "AC-6, CM-5",
      """unix_chkpwd runs set-gid shadow (or setuid root) to verify passwords. If writable by
      non-root, or setuid root on Debian, it is a privilege-escalation vector.""",
      """Reinstall libpam-modules / pam; expected mode 2755 root:shadow (Debian) or 0755 with
      capabilities (Fedora).""")
_rule("PAM-089", "info", "perms", "unix_chkpwd helper not found in tree",
      "CWE-1188", _T_PRIV, "", "CM-6",
      """pam_unix relies on unix_chkpwd for non-root password checks (screen lockers). It was
      not found in the collected tree; collection may be incomplete.""",
      """Include /sbin and /usr/sbin in the collected tree or verify the package.""")
_rule("PAM-090", "medium", "securetty", "securetty permits pseudo-terminals for root",
      "CWE-284", _T_VALID, "", "AC-17, IA-2",
      """pts/* entries in /etc/securetty allow direct root logins over remote pseudo
      terminals through pam_securetty-protected services.""",
      """Remove pts/* and other remote entries; keep only console / tty1..tty6.""")
_rule("PAM-091", "low", "session", "Login service has no pam_limits session module",
      "CWE-770", "T1499 Endpoint Denial of Service", "", "SC-6",
      """Resource limits in /etc/security/limits.conf are not applied to sessions opened via
      this service (fork bombs, core dumps with secrets).""",
      """Add 'session required pam_limits.so'.""")
_rule("PAM-092", "low", "session", "pam_umask / pam_mkhomedir umask too permissive",
      "CWE-276", _T_LOGS, "CIS 5.4.3.3", "AC-3",
      """A umask without group/other masking creates world-readable home directories and
      files.""",
      """Use umask=0027 (or 0077).""")
# ── login.defs ────────────────────────────────────────────────
_rule("DEF-001", "high", "login.defs", "ENCRYPT_METHOD uses DES or MD5",
      "CWE-328", _T_CRACK, "CIS 5.4.1.4", "IA-5(1)(c)",
      """Passwords set via passwd/chpasswd/useradd are hashed with a broken algorithm.""",
      """Set ENCRYPT_METHOD YESCRYPT (or SHA512) in /etc/login.defs.""")
_rule("DEF-002", "medium", "login.defs", "ENCRYPT_METHOD not set",
      "CWE-916", _T_CRACK, "CIS 5.4.1.4", "IA-5(1)(c)",
      """Without ENCRYPT_METHOD shadow utilities fall back to MD5_CRYPT_ENAB or DES.""",
      """Set ENCRYPT_METHOD YESCRYPT or SHA512 explicitly.""")
_rule("DEF-003", "low", "login.defs", "SHA_CRYPT rounds / YESCRYPT cost below baseline",
      "CWE-916", _T_CRACK, "", "IA-5(1)(c)",
      """Low cost factors make offline cracking of shadow hashes cheaper.""",
      """SHA_CRYPT_MIN_ROUNDS 65536 or YESCRYPT_COST_FACTOR 5+.""")
_rule("DEF-004", "medium", "login.defs", "PASS_MAX_DAYS too long or unlimited",
      "CWE-262", _T_VALID, "CIS 5.4.1.1", "IA-5(1)(d)",
      """Passwords never expire, so compromised credentials stay valid indefinitely.""",
      """Set PASS_MAX_DAYS 365 (or per organisational policy).""")
_rule("DEF-005", "low", "login.defs", "PASS_MIN_DAYS is 0",
      "CWE-262", _T_VALID, "CIS 5.4.1.2", "IA-5(1)(d)",
      """Users can change their password repeatedly to flush history and reuse the old one.""",
      """Set PASS_MIN_DAYS 1.""")
_rule("DEF-006", "low", "login.defs", "PASS_WARN_AGE below 7 days",
      "CWE-262", _T_VALID, "CIS 5.4.1.3", "IA-5",
      """Users receive too little warning before expiry.""",
      """Set PASS_WARN_AGE 7.""")
_rule("DEF-007", "medium", "login.defs", "Default UMASK too permissive",
      "CWE-276", _T_LOGS, "CIS 5.4.3.3", "AC-3",
      """New home directories and files are group/world readable or writable.""",
      """Set UMASK 027 and HOME_MODE 0750.""")
_rule("DEF-008", "low", "login.defs", "Failed-login logging disabled",
      "CWE-778", _T_BRUTE, "", "AU-2, AC-7",
      """FAILLOG_ENAB / LOG_UNKFAIL_ENAB / SYSLOG_SU_ENAB is disabled, hiding brute force
      and su abuse.""",
      """Set FAILLOG_ENAB yes and SYSLOG_SU_ENAB yes (keep LOG_UNKFAIL_ENAB no).""")
_rule("DEF-009", "medium", "login.defs", "LOG_UNKFAIL_ENAB logs unknown user names",
      "CWE-532", _T_LOGS, "", "AU-9",
      """Users often type their password into the login prompt; with LOG_UNKFAIL_ENAB yes it
      is written to the failure log.""",
      """Set LOG_UNKFAIL_ENAB no.""")
_rule("DEF-010", "low", "login.defs", "LOGIN_RETRIES above 5",
      "CWE-307", _T_BRUTE, "", "AC-7",
      """Many attempts per login session ease guessing.""",
      """Set LOGIN_RETRIES 3 to 5.""")
_rule("DEF-011", "info", "login.defs", "/etc/login.defs not found",
      "CWE-1188", _T_VALID, "CIS 5.4.1", "CM-6",
      """login.defs controls hashing and ageing for shadow utilities; it is absent from the
      audited tree.""",
      """Collect /etc/login.defs or install the shadow package defaults.""")
# ── pwquality.conf ────────────────────────────────────────────
_rule("PWQ-001", "high", "pwquality", "pwquality enforcing = 0 (warn only)",
      "CWE-521", _T_GUESS, "CIS 5.3.3.2", "IA-5(1)(a)",
      """With enforcing=0 pwquality only prints warnings; any password is accepted.""",
      """Set enforcing = 1.""")
_rule("PWQ-002", "low", "pwquality", "Character-class requirement weak (minclass/credits)",
      "CWE-521", _T_GUESS, "CIS 5.3.3.2.3", "IA-5(1)(a)",
      """Neither minclass>=3 nor negative dcredit/ucredit/lcredit/ocredit force mixed
      character classes.""",
      """Set minclass = 4 (or negative credits).""")
_rule("PWQ-003", "low", "pwquality", "Dictionary / user-name checks disabled",
      "CWE-521", _T_GUESS, "CIS 5.3.3.2.6", "IA-5(1)(a)",
      """dictcheck=0 or usercheck=0 allows dictionary words or the user name as password.""",
      """Set dictcheck = 1 and usercheck = 1.""")
_rule("PWQ-004", "low", "pwquality", "maxrepeat / maxsequence not limited",
      "CWE-521", _T_GUESS, "CIS 5.3.3.2.4", "IA-5(1)(a)",
      """'aaaaaaaa1234' style passwords pass without repeat/sequence limits.""",
      """Set maxrepeat = 3 and maxsequence = 3.""")
_rule("PWQ-005", "low", "pwquality", "difok too low",
      "CWE-521", _T_GUESS, "CIS 5.3.3.2.1", "IA-5(1)(b)",
      """New passwords may differ from the old one by a single character.""",
      """Set difok = 2 or higher.""")
_rule("PWQ-006", "info", "pwquality", "pwquality.conf not found",
      "CWE-1188", _T_GUESS, "CIS 5.3.3.2", "CM-6",
      """pam_pwquality defaults (minlen=8, no class requirement) apply.""",
      """Create /etc/security/pwquality.conf with an explicit policy.""")
# ── faillock.conf / pwhistory.conf ────────────────────────────
_rule("FLK-001", "info", "lockout", "faillock.conf not found",
      "CWE-1188", _T_BRUTE, "CIS 5.3.3.1", "CM-6",
      """pam_faillock defaults apply (deny=3, unlock_time=600) unless set on module lines.""",
      """Create /etc/security/faillock.conf with explicit settings.""")
_rule("FLK-002", "medium", "lockout", "faillock local_users_only excludes directory users",
      "CWE-307", _T_BRUTE, "", "AC-7",
      """With local_users_only centrally managed (LDAP/SSSD) accounts are never locked.""",
      """Remove local_users_only or ensure the directory enforces lockout.""")
_rule("HIS-001", "info", "password", "pwhistory.conf remember below baseline",
      "CWE-262", _T_GUESS, "CIS 5.3.3.3.1", "IA-5(1)(e)",
      """/etc/security/pwhistory.conf configures a small history depth.""",
      """Set remember = 24 and enforce_for_root.""")
# ── pam_env.conf ──────────────────────────────────────────────
_rule("ENV-001", "medium", "exec", "pam_env.conf sets dangerous loader / path variables",
      "CWE-426", _T_HIJ, "", "CM-6",
      """LD_PRELOAD, LD_LIBRARY_PATH or a PATH beginning with a writable directory defined in
      pam_env.conf / /etc/environment applies to every PAM session.""",
      """Remove loader variables; keep PATH to root-owned directories.""")

def rule_for(rid: str) -> Dict[str, str]:
    return RULES.get(rid, {"id": rid, "severity": "info", "category": "misc", "title": rid,
                           "cwe": "", "mitre": "", "cis": "", "nist": "", "why": "", "fix": ""})
