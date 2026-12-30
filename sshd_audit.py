#!/usr/bin/env python3
"""
sshd-hardening-auditor: audit SSH server hardening
===================================================

Audits an sshd_config, a server's effective config via `sshd -T`, or what a
live SSH server actually offers on the wire (--remote host[:port]) against CIS
Benchmark / NIST-aligned SSH hardening recommendations: auth settings, the key
exchange / host key / cipher / MAC algorithms (SHA-1, CBC, 64-bit MACs,
encrypt-and-MAC, NIST curves, no post-quantum KEX, Terrapin CVE-2023-48795),
host key sizes and file permissions.
No third-party dependencies, stdlib only, works anywhere Python 3.8+ runs.

Parsing follows sshd's own rules: `Include` files are expanded in place,
the FIRST value of a directive wins, and settings inside `Match` blocks
don't override the global ones. See README.md and docs/CLI-CONTRACT.md.

Copyright (c) 2026 Errant Solutions. MIT licensed (see LICENSE).
"""
__version__ = "2.1.0"

import argparse
import glob
import html
import json
import os
import re
import socket
import stat
import struct
import subprocess
import sys
import base64
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Rule:
    key: str
    expected: str          # expected value, or a predicate description
    severity: str           # HIGH, MEDIUM, LOW
    rationale: str
    check: callable = None  # optional custom check(value) -> bool
    level: int = 1          # CIS profile: 1 = Level 1 (and non-CIS rules), 2 = Level 2 only


def _bool_true(v):
    return v is not None and v.strip().lower() in ("yes", "true", "1")


def _bool_false(v):
    return v is not None and v.strip().lower() in ("no", "false", "0")


def _int_at_most(n):
    def f(v):
        try:
            return v is not None and int(v.strip()) <= n
        except ValueError:
            return False
    return f


def _seconds(v):
    """sshd's time format (sshd_config(5) TIME FORMATS, misc.c convtime): '90', '90s', '1m30s',
    '2h', '1w'; a trailing bare number counts as seconds ('1m30' = 90, as sshd -T shows);
    None when it isn't one."""
    v = (v or "").strip().lower()
    if not v:
        return None
    if v.isdigit():
        return int(v)
    total, num = 0, ""
    for ch in v:
        if ch.isdigit():
            num += ch
        elif ch in "smhdw" and num:
            total += int(num) * {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[ch]
            num = ""
        else:
            return None
    return total + int(num) if num else total


def _between(lo, hi, parse=int):
    """lo <= value <= hi (0 means 'no limit' / 'disabled' for the directives this is used on)."""
    def f(v):
        try:
            n = parse(v.strip()) if v is not None else None
        except ValueError:
            return False
        return n is not None and lo <= n <= hi
    return f


def _int_at_least(n):
    def f(v):
        try:
            return v is not None and int(v.strip()) >= n
        except ValueError:
            return False
    return f


# Algorithm policy: name -> (severity, reason). Anything not listed is fine.
_SHA1_KEX = "SHA-1 based key exchange"
ALGORITHM_POLICY = {
    "kexalgorithms": {
        "diffie-hellman-group1-sha1": ("HIGH", "1024-bit DH group with SHA-1"),
        "diffie-hellman-group14-sha1": ("HIGH", _SHA1_KEX),
        "diffie-hellman-group-exchange-sha1": ("HIGH", _SHA1_KEX),
        "gss-group1-sha1-": ("HIGH", "GSSAPI 1024-bit DH with SHA-1"),
        "gss-group14-sha1-": ("HIGH", _SHA1_KEX),
        "gss-gex-sha1-": ("HIGH", _SHA1_KEX),
        "ecdh-sha2-nistp256": ("LOW", "NIST P-curve (prefer curve25519/sntrup761/mlkem768)"),
        "ecdh-sha2-nistp384": ("LOW", "NIST P-curve (prefer curve25519/sntrup761/mlkem768)"),
        "ecdh-sha2-nistp521": ("LOW", "NIST P-curve (prefer curve25519/sntrup761/mlkem768)"),
    },
    "hostkeyalgorithms": {
        "ssh-dss": ("HIGH", "DSA host keys are 1024-bit and SHA-1 signed"),
        "ssh-dss-cert-v01@openssh.com": ("HIGH", "DSA host certificates"),
        "ssh-rsa": ("MEDIUM", "RSA signatures with SHA-1 (use rsa-sha2-256/512)"),
        "ssh-rsa-cert-v01@openssh.com": ("MEDIUM", "RSA certificates signed with SHA-1"),
        "ecdsa-sha2-nistp256": ("LOW", "NIST P-curve host key (prefer ssh-ed25519)"),
        "ecdsa-sha2-nistp384": ("LOW", "NIST P-curve host key (prefer ssh-ed25519)"),
        "ecdsa-sha2-nistp521": ("LOW", "NIST P-curve host key (prefer ssh-ed25519)"),
    },
    "ciphers": dict({c: ("HIGH", "CBC mode / broken legacy cipher") for c in (
        "arcfour", "arcfour128", "arcfour256", "aes128-cbc", "aes192-cbc", "aes256-cbc", "blowfish-cbc",
        "cast128-cbc", "3des-cbc", "des-cbc", "rijndael-cbc@lysator.liu.se", "none")}),
    "macs": {
        "hmac-md5": ("HIGH", "MD5"), "hmac-md5-96": ("HIGH", "MD5, truncated"),
        "hmac-md5-etm@openssh.com": ("HIGH", "MD5"), "hmac-md5-96-etm@openssh.com": ("HIGH", "MD5, truncated"),
        "hmac-sha1-96": ("HIGH", "SHA-1, truncated to 96 bits"),
        "hmac-sha1-96-etm@openssh.com": ("HIGH", "SHA-1, truncated to 96 bits"),
        "hmac-sha1": ("MEDIUM", "SHA-1, encrypt-and-MAC"), "hmac-sha1-etm@openssh.com": ("MEDIUM", "SHA-1"),
        "umac-64@openssh.com": ("MEDIUM", "64-bit tag, encrypt-and-MAC"), "umac-64-etm@openssh.com": ("MEDIUM", "64-bit tag"),
        "hmac-ripemd160": ("MEDIUM", "RIPEMD-160"), "hmac-ripemd160@openssh.com": ("MEDIUM", "RIPEMD-160"),
        "hmac-sha2-256": ("LOW", "encrypt-and-MAC (prefer the -etm@openssh.com variant)"),
        "hmac-sha2-512": ("LOW", "encrypt-and-MAC (prefer the -etm@openssh.com variant)"),
        "umac-128@openssh.com": ("LOW", "encrypt-and-MAC (prefer the -etm@openssh.com variant)"),
    },
}
# kept for callers of 1.1: the HIGH sets
WEAK_KEX = {k for k, v in ALGORITHM_POLICY["kexalgorithms"].items() if v[0] == "HIGH"}
WEAK_CIPHERS = set(ALGORITHM_POLICY["ciphers"])
WEAK_MACS = {k for k, v in ALGORITHM_POLICY["macs"].items() if v[0] == "HIGH"}
PQ_KEX = ("sntrup761x25519-sha512@openssh.com", "sntrup761x25519-sha512", "mlkem768x25519-sha256")
SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


def _alg_policy(directive, alg):
    pol = ALGORITHM_POLICY[directive]
    if alg in pol:
        return pol[alg]
    for prefix, v in pol.items():  # GSSAPI KEX names carry a mechanism suffix
        if prefix.endswith("-") and alg.startswith(prefix):
            return v
    return None


RULES = [
    Rule("PermitRootLogin", "no", "HIGH",
         "Root login over SSH bypasses per-user accountability and audit trails; use sudo/su after a normal-user login instead.",
         check=lambda v: v is not None and v.strip().lower() in ("no", "prohibit-password", "without-password", "forced-commands-only")),
    Rule("PasswordAuthentication", "no", "HIGH",
         "Password auth is brute-forceable; key-based (or hardware-token) auth should be the only path in.",
         check=_bool_false),
    Rule("PermitEmptyPasswords", "no", "HIGH",
         "Empty passwords are a trivial full compromise if PasswordAuthentication is ever re-enabled.",
         check=_bool_false),
    Rule("Protocol", "2", "HIGH",
         "SSH protocol 1 has known cryptographic breaks; only protocol 2 should be permitted.",
         check=lambda v: v is None or v.strip() == "2"),
    Rule("X11Forwarding", "no", "MEDIUM",
         "X11 forwarding expands the attack surface and is rarely needed on servers.",
         check=_bool_false, level=2),
    Rule("MaxAuthTries", "<=4", "MEDIUM",
         "Lower auth-attempt ceilings slow down credential-guessing.",
         check=_int_at_most(4)),
    Rule("ClientAliveInterval", ">0", "LOW",
         "Idle sessions should eventually be reaped to limit exposure of unattended terminals.",
         check=lambda v: (_seconds(v) or 0) > 0),
    Rule("LoginGraceTime", "1-60 seconds", "LOW",
         "A short grace time limits how long a half-open connection can be held (0 means no limit at all).",
         check=_between(1, 60, _seconds)),
    Rule("PermitUserEnvironment", "no", "MEDIUM",
         "User-controlled environment variables can be used to bypass restrictions in some configurations.",
         check=_bool_false),
    Rule("IgnoreRhosts", "yes", "MEDIUM",
         "Rhosts-based trust is legacy and easily spoofed; it should always be ignored.",
         check=_bool_true),
    Rule("HostbasedAuthentication", "no", "HIGH",
         "Host-based auth trusts the source machine's identity rather than a credential — avoid it.",
         check=_bool_false),
    Rule("AllowTcpForwarding", "no", "LOW",
         "Arbitrary TCP forwarding can be used to pivot through the server into internal networks; disable unless required.",
         check=_bool_false, level=2),
    Rule("UsePAM", "yes", "LOW",
         "PAM integration centralizes auth policy (lockouts, MFA modules) — usually desirable.",
         check=_bool_true),
    Rule("LogLevel", "INFO or VERBOSE", "LOW",
         "CIS: INFO or VERBOSE logging records logins (VERBOSE also records the key fingerprint used).",
         check=lambda v: v is not None and v.strip().upper() in ("INFO", "VERBOSE")),
    Rule("MaxSessions", "<=10", "LOW",
         "CIS: limit concurrent sessions per connection.", check=_int_at_most(10)),
    Rule("MaxStartups", "10:30:60 or stricter", "LOW",
         "CIS: throttling unauthenticated connections limits pre-auth DoS and brute forcing.",
         check=lambda v: _maxstartups_ok(v)),
    Rule("Banner", "a warning banner file", "LOW",
         "CIS: a legal/warning banner before authentication.",
         check=lambda v: v is not None and v.strip().lower() not in ("none", "")),
    Rule("StrictModes", "yes", "MEDIUM",
         "sshd should refuse logins when the user's files (~/.ssh, authorized_keys) are writable by others.",
         check=_bool_true),
    Rule("GSSAPIAuthentication", "no", "LOW",
         "CIS: disable GSSAPI (Kerberos) authentication unless it's used.", check=_bool_false, level=2),
    Rule("KbdInteractiveAuthentication", "no", "MEDIUM",
         "Keyboard-interactive auth is a second password path (through PAM) even with PasswordAuthentication no.",
         check=_bool_false),
    Rule("AllowUsers/AllowGroups", "an allow/deny list", "LOW",
         "CIS: restrict which accounts may log in over SSH (AllowUsers/AllowGroups/DenyUsers/DenyGroups).",
         check=lambda v: v is not None),
    Rule("ClientAliveCountMax", "1-3", "LOW",
         "CIS: unresponsive clients are dropped after ClientAliveInterval x ClientAliveCountMax "
         "(0 disables dropping them, OpenSSH 8.2+).",
         check=_between(1, 3)),
]


PROFILES = ("l1", "l2")

# What --fix writes for each failing directive. Directives that need a site decision
# (AllowUsers/AllowGroups) or that modern OpenSSH no longer has (Protocol) are not listed.
FIXES = {
    "PermitRootLogin": "no",
    "PasswordAuthentication": "no",
    "PermitEmptyPasswords": "no",
    "X11Forwarding": "no",
    "MaxAuthTries": "4",
    "ClientAliveInterval": "300",
    "LoginGraceTime": "60",
    "PermitUserEnvironment": "no",
    "IgnoreRhosts": "yes",
    "HostbasedAuthentication": "no",
    "AllowTcpForwarding": "no",
    "UsePAM": "yes",
    "LogLevel": "VERBOSE",
    "MaxSessions": "10",
    "MaxStartups": "10:30:60",
    "Banner": "/etc/issue.net",
    "StrictModes": "yes",
    "GSSAPIAuthentication": "no",
    "KbdInteractiveAuthentication": "no",
    "ClientAliveCountMax": "3",
}


def fix_snippet(results: list) -> str:
    """An sshd_config drop-in that sets every failing directive to its recommended value.

    Never edits a config itself: the owner reviews it and installs it.
    """
    lines = ["# Generated by sshd-hardening-auditor --fix. Review before use.",
             "# sshd keeps the FIRST value it sees: install this file where its Include line comes before",
             "# the conflicting directives (Debian/Ubuntu/Fedora put `Include /etc/ssh/sshd_config.d/*.conf`",
             "# at the top of sshd_config). Check with `sshd -t`, keep a second session open, then reload.",
             ""]
    n = 0
    todo = []
    for r in results:
        if r["pass"]:
            continue
        if r["key"] == "AllowUsers/AllowGroups":
            todo.append("# AllowUsers/AllowGroups: needs your list of accounts, e.g. `AllowGroups ssh-users`")
        elif r["key"] in FIXES:
            if r["key"] == "PasswordAuthentication":
                lines.append("# Make sure a working key login exists first, or this locks you out.")
            lines.append("%s %s" % (r["key"], FIXES[r["key"]]))
            n += 1
        elif r["key"].lower().split(":")[0] in ("kexalgorithms", "ciphers", "macs", "hostkeyalgorithms"):
            todo.append("# %s: remove the weak algorithm(s) reported above (e.g. `%s -<name>`)" % (r["key"], r["key"]))
    if not n and not todo:
        lines.append("# Nothing to fix.")
    lines.extend(todo)
    return "\n".join(lines) + "\n"


def _maxstartups_ok(v):
    if v is None:
        return False
    parts = v.strip().split(":")
    try:
        nums = [int(x) for x in parts]
    except ValueError:
        return False
    if len(nums) == 1:
        return nums[0] <= 10
    if len(nums) != 3:
        return False
    start, rate, full = nums
    return start <= 10 and rate >= 30 and full <= 60


DEFAULT_SSH_DIR = "/etc/ssh"


def _read_with_includes(path: str, depth: int = 0, base_dir: str = DEFAULT_SSH_DIR) -> list:
    """Return the config's lines with every `Include` directive expanded in place.

    sshd expands Include (glob patterns allowed; relative paths are taken as
    relative to /etc/ssh) before it applies "first value wins", so a drop-in
    such as /etc/ssh/sshd_config.d/50-cloud-init.conf that sets
    `PasswordAuthentication yes` overrides a later `PasswordAuthentication no`
    in the main file. Auditing the main file alone would miss exactly that.
    """
    if depth > 16:
        raise ValueError(f"Include nesting too deep at {path}")
    with open(path) as f:
        text = f.read()
    return _expand_includes(text, depth, base_dir)


def _expand_includes(text: str, depth: int = 0, base_dir: str = DEFAULT_SSH_DIR) -> list:
    out = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "include":
            for pattern in parts[1].split():
                if not os.path.isabs(pattern):
                    pattern = os.path.join(base_dir, pattern)
                for inc in sorted(glob.glob(pattern)):
                    out.extend(_read_with_includes(inc, depth + 1, base_dir))
            continue
        out.append(raw)
    return out


KEYWORD_ALIASES = {"challengeresponseauthentication": "kbdinteractiveauthentication"}


def parse_sshd_config(text: str) -> dict:
    """Parse sshd_config text into {directive_lower: value} with sshd's own rules.

    sshd_config(5): "Unless noted otherwise, for each keyword, the first
    obtained value will be used." Directives after the first `Match` line
    only apply to connections matching that block, so they never override
    the global value and are not used for the global audit.
    """
    cfg = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        # sshd accepts "Keyword value", "Keyword=value" and "Keyword = value".
        m = re.match(r"([A-Za-z0-9]+)\s*(?:=\s*|\s+)(.*)$", line)
        key = (m.group(1) if m else line).lower()
        # deprecated spellings are the same option inside sshd, so the first of EITHER wins
        key = KEYWORD_ALIASES.get(key, key)
        if key == "match":
            break
        if not m or not m.group(2).strip():
            continue
        cfg.setdefault(key, m.group(2).strip())
        cfg.setdefault("_all", []).append((key, m.group(2).strip()))
    return cfg


def judge_algorithms(lists: dict, source: str = "config") -> list:
    """lists: {directive: [algorithm, ...]} -> one result per directive (worst severity wins)."""
    results = []
    labels = {"kexalgorithms": "key exchange", "hostkeyalgorithms": "host key", "ciphers": "cipher", "macs": "MAC"}
    for directive in ("kexalgorithms", "hostkeyalgorithms", "ciphers", "macs"):
        algs = lists.get(directive)
        if algs is None:
            continue
        bad = [(a,) + _alg_policy(directive, a) for a in algs if _alg_policy(directive, a)]
        sev = min((b[1] for b in bad), key=lambda x: SEVERITY_ORDER[x], default="HIGH")
        results.append({
            "key": directive,
            "severity": sev,
            "value": ",".join(algs),
            "expected": f"no weak {labels[directive]} algorithms",
            "pass": not bad,
            "rationale": ("Weak %s algorithm(s) %s: %s." % (labels[directive], "offered" if source == "remote" else "permitted",
                                                            "; ".join("%s (%s, %s)" % b for b in bad)))
                         if bad else f"Only modern {labels[directive]} algorithms.",
        })
    kex = lists.get("kexalgorithms")
    if kex is not None:
        pq = [a for a in kex if a in PQ_KEX]
        results.append({
            "key": "post-quantum-kex", "severity": "LOW", "value": ",".join(pq) or "(none)",
            "expected": "sntrup761x25519-sha512 or mlkem768x25519-sha256",
            "pass": bool(pq),
            "rationale": "A hybrid post-quantum key exchange protects recorded sessions against later quantum "
                         "decryption (\"harvest now, decrypt later\"); OpenSSH 9.0+ offers sntrup761, 9.9+ mlkem768.",
        })
    return results


def _algorithm_lists(cfg: dict) -> dict:
    """Explicitly configured (or sshd -T expanded) algorithm lists. A list using +/-/^ modifiers is relative
    to OpenSSH's compiled-in default: only the named algorithms are judged then."""
    out = {}
    for directive in ("kexalgorithms", "hostkeyalgorithms", "ciphers", "macs"):
        val = cfg.get(directive)
        if val:
            out[directive] = [a.strip() for a in val.lstrip("+-^").split(",") if a.strip()]
            if val.startswith("-"):
                out[directive] = []  # removing algorithms can only make the default list safer
    return out


def get_kex_ciphers_macs(cfg: dict):
    """Failing algorithm results only (1.1 behaviour, kept for importers)."""
    return [r for r in judge_algorithms(_algorithm_lists(cfg)) if not r["pass"] and r["key"] != "post-quantum-kex"]


# --------------------------------------------------------------------------- remote scan

def ssh_kexinit(host: str, port: int = 22, timeout: float = 10) -> dict:
    """Connect, exchange identification strings and read the server's SSH_MSG_KEXINIT
    (RFC 4253 7.1). No authentication is attempted; nothing past KEXINIT is sent."""
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.sendall(("SSH-2.0-sshd_hardening_auditor_%s\r\n" % __version__).encode())
        buf, banner = b"", None
        while banner is None:
            data = s.recv(4096)
            if not data:
                raise OSError("connection closed before the SSH identification string")
            buf += data
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if line.startswith(b"SSH-"):
                    banner = line.rstrip(b"\r").decode("utf-8", "replace")
                    break
            if banner is None and len(buf) > 65536:
                raise OSError("no SSH identification string")
        while len(buf) < 5:
            data = s.recv(4096)
            if not data:
                raise OSError("connection closed before KEXINIT")
            buf += data
        plen, pad = struct.unpack(">IB", buf[:5])
        if plen > 256 * 1024:
            raise OSError("implausible packet length %d" % plen)
        while len(buf) < 4 + plen:
            data = s.recv(65536)
            if not data:
                raise OSError("connection closed during KEXINIT")
            buf += data
    payload = buf[5:4 + plen - pad]
    if not payload or payload[0] != 20:
        raise OSError("first packet is not KEXINIT (type %s)" % (payload[0] if payload else "none"))
    names = ["kexalgorithms", "hostkeyalgorithms", "ciphers_c2s", "ciphers", "macs_c2s", "macs",
             "compression_c2s", "compression", "languages_c2s", "languages"]
    out, p = {"banner": banner}, 17
    for n in names:
        if p + 4 > len(payload):
            raise OSError("malformed KEXINIT")
        (ln,) = struct.unpack(">I", payload[p:p + 4])
        p += 4
        if p + ln > len(payload):
            raise OSError("malformed KEXINIT")
        out[n] = [x for x in payload[p:p + ln].decode("ascii", "replace").split(",") if x]
        p += ln
    return out


def audit_remote(host: str, port: int, timeout: float = 10):
    k = ssh_kexinit(host, port, timeout)
    real_kex = [a for a in k["kexalgorithms"] if not a.startswith(("ext-info-", "kex-strict-"))]
    lists = {"kexalgorithms": real_kex, "hostkeyalgorithms": k["hostkeyalgorithms"],
             "ciphers": sorted(set(k["ciphers"]) | set(k["ciphers_c2s"]), key=(k["ciphers"] + k["ciphers_c2s"]).index),
             "macs": sorted(set(k["macs"]) | set(k["macs_c2s"]), key=(k["macs"] + k["macs_c2s"]).index)}
    results = judge_algorithms(lists, "remote")
    strict = "kex-strict-s-v00@openssh.com" in k["kexalgorithms"]
    affected = [c for c in lists["ciphers"] if c == "chacha20-poly1305@openssh.com"]
    if any(c.endswith("-cbc") for c in lists["ciphers"]):
        affected += [m for m in lists["macs"] if m.endswith("-etm@openssh.com")]
    results.append({
        "key": "terrapin", "severity": "MEDIUM", "value": "strict kex" if strict else ",".join(affected) or "-",
        "expected": "kex-strict-s-v00@openssh.com, or no chacha20-poly1305 / CBC+EtM",
        "pass": strict or not affected,
        "rationale": "Terrapin (CVE-2023-48795): without strict key exchange, an attacker in the middle can strip "
                     "messages at the start of the session when %s is used. Update OpenSSH (9.6+) or remove them."
                     % (", ".join(affected) or "chacha20-poly1305 or CBC+EtM"),
    })
    zlib = "zlib" in k["compression"]
    results.append({
        "key": "compression", "severity": "LOW", "value": ",".join(k["compression"]),
        "expected": "none or zlib@openssh.com (after authentication)", "pass": not zlib,
        "rationale": "Pre-authentication zlib compression exposes the decompressor to unauthenticated clients.",
    })
    return k["banner"], results


# --------------------------------------------------------------------------- host keys and file permissions

def _rsa_bits_from_pub(b64):
    blob = base64.b64decode(b64)
    fields, p = [], 0
    while p < len(blob) and len(fields) < 3:
        (n,) = struct.unpack(">I", blob[p:p + 4])
        fields.append(blob[p + 4:p + 4 + n])
        p += 4 + n
    return int.from_bytes(fields[2], "big").bit_length()


def audit_files(config_path, cfg: dict) -> list:
    """CIS 5.2.1-5.2.3: sshd_config and host key file ownership/permissions, plus host key types/sizes."""
    results = []

    def perm(path, max_mode, label, sev_loose="LOW"):
        try:
            st = os.stat(path)
        except OSError:
            return
        mode = stat.S_IMODE(st.st_mode)
        bad = []
        if st.st_uid != 0:
            bad.append("owned by uid %d (want root)" % st.st_uid)
        if mode & ~max_mode:
            bad.append("mode %04o (want %04o or stricter)" % (mode, max_mode))
        writable = mode & 0o022 or st.st_uid != 0
        sev = "MEDIUM" if writable else sev_loose
        results.append({"key": f"perms:{path}", "severity": sev, "value": "%04o uid=%d" % (mode, st.st_uid),
                        "expected": "root, %04o or stricter" % max_mode, "pass": not bad,
                        "rationale": f"CIS: the {label} must be owned by root and not readable/writable by others"
                                     + (": " + "; ".join(bad) if bad else ".")})

    if config_path:
        perm(config_path, 0o600, "sshd_config")
    keys = [v for k, v in cfg.get("_all", []) if k == "hostkey"] or [
        "/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ecdsa_key", "/etc/ssh/ssh_host_ed25519_key"]
    for key in keys:
        if not os.path.exists(key):
            continue
        perm(key, 0o600, "host private key", "MEDIUM")
        try:
            with open(key + ".pub") as f:
                typ, b64 = f.read().split()[:2]
        except (OSError, ValueError):
            continue
        if typ == "ssh-dss":
            results.append({"key": f"hostkey:{key}", "severity": "HIGH", "value": typ, "expected": "ed25519 / RSA >= 3072",
                            "pass": False, "rationale": "DSA host keys are 1024-bit and SHA-1 only."})
        elif typ == "ssh-rsa":
            try:
                bits = _rsa_bits_from_pub(b64)
            except (ValueError, struct.error, IndexError):
                continue
            sev = "HIGH" if bits < 2048 else "LOW"
            results.append({"key": f"hostkey:{key}", "severity": sev, "value": "RSA %d" % bits,
                            "expected": "RSA >= 3072 (or ed25519)", "pass": bits >= 3072,
                            "rationale": "RSA host keys under 2048 bits are breakable; NIST SP 800-57 asks for 3072 "
                                         "bits for use past 2030."})
    return results


# What OpenSSH's sshd uses when a directive is not set at all (sshd_config(5),
# OpenSSH 7.0+). An unset directive is judged on this value -- e.g. an unset
# PermitRootLogin is "prohibit-password", which is fine, while an unset
# MaxAuthTries is 6, which is not.
OPENSSH_DEFAULTS = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "permitemptypasswords": "no",
    "protocol": "2",
    "x11forwarding": "no",
    "maxauthtries": "6",
    "clientaliveinterval": "0",
    "logingracetime": "120",
    "permituserenvironment": "no",
    "ignorerhosts": "yes",
    "hostbasedauthentication": "no",
    "allowtcpforwarding": "yes",
    "usepam": "no",
    "loglevel": "INFO",
    "maxsessions": "10",
    "maxstartups": "10:30:100",
    "banner": "none",
    "strictmodes": "yes",
    "gssapiauthentication": "no",
    "kbdinteractiveauthentication": "yes",
    "clientalivecountmax": "3",
}
ALIASES = {"kbdinteractiveauthentication": ("challengeresponseauthentication",)}


def audit(cfg: dict, profile: str = "l2") -> list:
    """profile "l2" checks every rule; "l1" leaves out the CIS Level 2 only ones."""
    results = []
    for rule in RULES:
        if profile == "l1" and rule.level == 2:
            continue
        if rule.key == "AllowUsers/AllowGroups":
            lists = [f"{k} {cfg[k]}" for k in ("allowusers", "allowgroups", "denyusers", "denygroups") if k in cfg]
            results.append({"key": rule.key, "value": "; ".join(lists) or "(none)", "expected": rule.expected,
                            "severity": rule.severity, "pass": bool(lists), "rationale": rule.rationale})
            continue
        val = cfg.get(rule.key.lower())
        for alias in ALIASES.get(rule.key.lower(), ()):
            if val is None:
                val = cfg.get(alias)
        shown = val
        if val is None:
            val = OPENSSH_DEFAULTS.get(rule.key.lower())
            shown = f"{val} (default)" if val is not None else "(default)"
        ok = rule.check(val) if rule.check else (val == rule.expected)
        results.append({
            "key": rule.key,
            "value": shown,
            "expected": rule.expected,
            "severity": rule.severity,
            "pass": bool(ok),
            "rationale": rule.rationale,
        })
    results.extend(judge_algorithms(_algorithm_lists(cfg)))
    return results


def render_text(results: list) -> str:
    lines = ["SSH Hardening Audit Report", "=" * 40, ""]
    fails = [r for r in results if not r["pass"]]
    passes = [r for r in results if r["pass"]]
    order = SEVERITY_ORDER
    fails.sort(key=lambda r: order.get(r["severity"], 9))
    if not fails:
        lines.append("✅ No findings — configuration matches all checked hardening rules.")
    for r in fails:
        lines.append(f"[{r['severity']}] {r['key']} = {r['value']}  (expected: {r['expected']})")
        lines.append(f"    {r['rationale']}")
        lines.append("")
    lines.append(f"Summary: {len(fails)} finding(s), {len(passes)} check(s) passed, {len(results)} total.")
    return "\n".join(lines)


def render_html(results: list) -> str:
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    rows = []
    for r in sorted(results, key=lambda r: (r["pass"], order.get(r["severity"], 9))):
        color = "#22c55e" if r["pass"] else {"HIGH": "#ef4444", "MEDIUM": "#f59e0b", "LOW": "#6b7280"}[r["severity"]]
        status = "PASS" if r["pass"] else f"FAIL ({r['severity']})"
        rows.append(
            f'<tr><td>{html.escape(str(r["key"]))}</td><td>{html.escape(str(r["value"]))}</td>'
            f'<td>{html.escape(str(r["expected"]))}</td>'
            f'<td style="color:{color};font-weight:600">{status}</td><td>{html.escape(str(r["rationale"]))}</td></tr>'
        )
    return f"""<!doctype html><html><head><meta charset="utf-8">
<title>SSH Hardening Audit Report</title>
<style>
body{{font-family:-apple-system,sans-serif;background:#0b0d12;color:#e6e8ee;padding:2rem}}
table{{width:100%;border-collapse:collapse}} td,th{{padding:8px 12px;border-bottom:1px solid #232734;text-align:left;font-size:0.9rem}}
th{{color:#8b93a3;text-transform:uppercase;font-size:0.75rem}}
</style></head><body>
<h1>SSH Hardening Audit Report</h1>
<table><tr><th>Directive</th><th>Value</th><th>Expected</th><th>Status</th><th>Rationale</th></tr>
{"".join(rows)}
</table></body></html>"""


def get_live_config() -> str:
    try:
        out = subprocess.run(["sshd", "-T"], capture_output=True, text=True)
    except FileNotFoundError:
        raise RuntimeError("`sshd` not found on PATH -- --live needs the OpenSSH server installed (try /usr/sbin in PATH, or run as root)")
    if out.returncode != 0:
        raise RuntimeError(f"`sshd -T` failed (exit {out.returncode}): {out.stderr.strip() or '(no output)'} -- it usually needs root")
    return out.stdout


def parse_remote(spec):
    spec = spec.strip()
    if spec.startswith("["):
        host, _, rest = spec[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else 22
    if spec.count(":") == 1:
        host, port = spec.split(":")
        return host, int(port)
    return spec, 22


SCHEMA_VERSION = 1
TOOL = "sshd-hardening-auditor"
ERRANT_CLI_INFO = {  # read by ci/gen_tools_table.py and ci/conformance.py (docs/CLI-STANDARD.md)
    "network": True,
    "unreachable_exit": 2,
    "fail_on_aliases": {},
    "legacy_flags": [],
    "no_fail_on": None,
}

EXAMPLES = """\
Examples:
  $ sshd-hardening-auditor /etc/ssh/sshd_config
  $ sudo sshd-hardening-auditor --live --fail-on medium
  $ sshd-hardening-auditor --remote server.example.com:22 --timeout 5
  $ sshd-hardening-auditor --json --fix fix.conf sshd_config

Exit codes:
  0  no finding at or above --fail-on
  1  at least one finding at or above --fail-on
  2  usage or input error: bad arguments, a config that cannot be read,
     `sshd -T` failing, or a --remote server that cannot be reached (legacy
     code, removed in the next major version; a stderr line says so)
  3  unexpected error
"""


def build_parser():
    ap = ErrantParser(
        prog=TOOL,
        description="Audit an sshd_config or a live SSH server for weak settings.",
        epilog=EXAMPLES)
    ap.add_argument("--version", action="version", version="%(prog)s " + __version__)
    tgt = ap.add_argument_group("Target")
    tgt.add_argument("config", nargs="?", default="/etc/ssh/sshd_config",
                     help="path to sshd_config (default /etc/ssh/sshd_config when other options are given)")
    tgt.add_argument("--live", action="store_true", help="run `sshd -T` instead of reading a file (needs root)")
    tgt.add_argument("--remote", metavar="HOST[:PORT]",
                     help="scan a running SSH server's offered algorithms over the network (no login)")
    tgt.add_argument("--profile", choices=list(PROFILES), default="l2",
                     help="CIS profile: l1 = Level 1 rules only (X11Forwarding, AllowTcpForwarding and "
                          "GSSAPIAuthentication are Level 2), l2 = all rules (default)")
    tgt.add_argument("--no-file-checks", action="store_true",
                     help="skip sshd_config/host key permission and host key size checks")
    out = ap.add_argument_group("Output")
    out.add_argument("--json", action="store_true", help="print one JSON document instead of text")
    out.add_argument("-q", "--quiet", action="store_true",
                     help="print nothing on stdout; the exit code (and errors on stderr) are the result")
    out.add_argument("--html", metavar="FILE", help="also write an HTML report to FILE")
    out.add_argument("--fix", metavar="FILE",
                     help="write an sshd_config drop-in that sets every failing directive to the recommended "
                          "value ('-' = stdout, stderr with --json); the config itself is never edited")
    fail = ap.add_argument_group("Failing")
    errant_add_fail_on(fail, "high", what="a finding",
                       extra="Severity is HIGH, MEDIUM or LOW, shown in brackets in the report.")
    net = ap.add_argument_group("Network")
    errant_add_timeout(net, 10, what="the --remote connection and each read")
    return ap


# BEGIN errant_cli
# Shared command-line block of the Errant Solutions free tools (stdlib only; tested on Python 3.7 to 3.14).
# Source of truth: errant-solutions-web/ci/errant_cli.py. It is vendored between the BEGIN/END markers
# into every single-file tool by ci/sync-errant-cli.py: do not edit the copy in a tool, edit the source
# and run the sync. Standard: errant-solutions-web/docs/CLI-STANDARD.md.
import argparse as _ec_argparse
import difflib as _ec_difflib
import os as _ec_os
import re as _ec_re
import shutil as _ec_shutil
import sys as _ec_sys
import textwrap as _ec_textwrap

ERRANT_CLI_VERSION = 1
ERRANT_HELP_COLUMNS = 80
ERRANT_FAIL_ON = ("high", "medium", "low", "never")


def errant_error(prog, what, todo):
    """The one error style: `<command>: error: <what> (<what to do>)` on stderr. Returns the line."""
    line = "%s: error: %s (%s)" % (prog, what, todo)
    print(line, file=_ec_sys.stderr)
    return line


def errant_selftest():
    """Call first thing in main(): ERRANT_SELFTEST_CRASH=1 forces an unexpected error, so exit code 3 is testable."""
    if _ec_os.environ.get("ERRANT_SELFTEST_CRASH"):
        raise RuntimeError("forced by ERRANT_SELFTEST_CRASH")


def errant_unexpected(prog, exc):
    """The one line for an unexpected error (no traceback); returns the exit code 3."""
    errant_error(prog, "unexpected %s: %s" % (type(exc).__name__, exc),
                 "this is a bug in %s, please report it at https://errant.solutions/contact.html" % prog)
    return 3


def errant_legacy_exit(code, reason):
    """One stderr line for an exit code kept for existing scripts, e.g. `exit 2 (legacy: unreachable target)`."""
    print("exit %d (legacy: %s)" % (code, reason), file=_ec_sys.stderr)


def errant_positive_seconds(text):
    try:
        value = float(text)
    except ValueError:
        value = 0.0
    if not value > 0 or value != value or value == float("inf"):
        raise _ec_argparse.ArgumentTypeError("must be a number of seconds above 0, e.g. 10")
    return value


def errant_add_timeout(parser, default=10.0, what="each network request"):
    """`--timeout SECONDS` for every tool that talks to the network."""
    return parser.add_argument("--timeout", type=errant_positive_seconds, default=default, metavar="SECONDS",
                               help="give up on %s after SECONDS (default %g)" % (what, default))


def errant_add_fail_on(parser, default, aliases=None, what="a finding", extra=""):
    """The one `--fail-on` flag: high|medium|low|never. `aliases` maps a legacy value onto one of them
    (accepted, documented in --help, same exit code as before). Read it with errant_fail_on(args.fail_on, aliases)."""
    aliases = dict(aliases or {})
    note = ""
    if aliases:
        note = " Also accepted: %s." % ", ".join("%s (= %s)" % (k, v) for k, v in sorted(aliases.items()))
    return parser.add_argument(
        "--fail-on", choices=list(ERRANT_FAIL_ON) + sorted(aliases), default=default,
        metavar="{%s}" % ",".join(ERRANT_FAIL_ON),
        help="exit 1 when %s is at or above this severity; never = always exit 0 for findings "
             "(default %s).%s%s" % (what, default, note, (" " + extra) if extra else ""))


def errant_fail_on(value, aliases=None):
    """Map an accepted alias onto high|medium|low|never."""
    return (aliases or {}).get(value, value)


def errant_severity_reaches(severity, fail_on):
    """True when `severity` (high|medium|low, any case) is at or above the canonical `fail_on` threshold."""
    if fail_on == "never":
        return False
    order = {"low": 1, "medium": 2, "high": 3}
    return order.get(str(severity).lower(), 0) >= order[fail_on]


class ErrantFormatter(_ec_argparse.RawDescriptionHelpFormatter):
    """Help at most 80 columns wide, whatever the terminal says; description and epilog are wrapped per
    paragraph (a paragraph with an indented line, such as `Examples:` or `Exit codes:` blocks, is kept as written); a long {a,b,c} choice list is
    shown as the option's name in the usage and spelled out in its help text."""

    def __init__(self, prog, indent_increment=2, max_help_position=24, width=None):
        if width is None:
            width = min(_ec_shutil.get_terminal_size().columns, ERRANT_HELP_COLUMNS) - 2
        super().__init__(prog, indent_increment, max_help_position, width)

    def _fill_text(self, text, width, indent):
        out = []
        for para in _ec_re.split(r"\n\s*\n", text.strip("\n")):
            lines = para.split("\n")
            if lines[0][:1] in (" ", "\t", "$") or any(ln[:1] in (" ", "\t") for ln in lines[1:]):
                out.append("\n".join(indent + ln if ln.strip() else ln for ln in lines))
            else:
                out.append(_ec_textwrap.fill(" ".join(p.strip() for p in lines), max(width, 20), initial_indent=indent,
                                             subsequent_indent=indent, break_long_words=False, break_on_hyphens=False))
        return "\n\n".join(out)

    @staticmethod
    def _long_choices(action):
        return (action.metavar is None and action.choices is not None
                and len(",".join(str(c) for c in action.choices)) > 24)

    def _metavar_formatter(self, action, default_metavar):
        if self._long_choices(action):
            name = action.dest.upper() if action.option_strings else action.dest
            return lambda tuple_size: (name,) * tuple_size
        return super()._metavar_formatter(action, default_metavar)

    def _get_help_string(self, action):
        text = action.help or ""
        if self._long_choices(action):
            text += " (one of: %s)" % ", ".join(str(c) for c in action.choices)
        return text


class ErrantParser(_ec_argparse.ArgumentParser):
    """argparse with the Errant standard behaviour: no abbreviations, did-you-mean for flags and choices,
    help on stderr and exit 2 when nothing (or a required argument) is given, errors in the one style
    `<command>: error: <what> (<what to do>)`, exit code 2 for every usage error."""

    def __init__(self, *args, **kwargs):
        # no allow_abbrev=False: before Python 3.8 it also refuses `-n5` and `-vq`; _ec_check_flags rejects abbreviations itself
        kwargs.setdefault("formatter_class", ErrantFormatter)
        self._ec_help_on_empty = kwargs.pop("help_on_empty", True)
        super().__init__(*args, **kwargs)

    # -- helpers -------------------------------------------------------------------------------------------
    def _ec_flags(self):
        return sorted(f for a in self._actions if a.help != _ec_argparse.SUPPRESS for f in a.option_strings if f.startswith("--"))

    def _ec_known(self):
        return {f for a in self._actions for f in a.option_strings}

    def _ec_hint(self):
        return "run `%s --help`" % self.prog

    def fail(self, what, todo=None):
        """Usage error from tool code: `<command>: error: <what> (<todo>)`, exit 2."""
        errant_error(self.prog, what, todo or self._ec_hint())
        _ec_sys.exit(2)

    def _ec_check_flags(self, args):
        """Unknown flags are reported first (before a missing required argument hides them)."""
        known = self._ec_known()
        for tok in args:
            if tok == "--":
                return
            if not tok.startswith("-") or tok == "-" or _ec_re.match(r"^-\d", tok):
                continue
            name = tok.split("=", 1)[0] if tok.startswith("--") else tok[:2]
            if name in known:
                continue
            near = [f for f in self._ec_flags() if name.startswith("--") and f.startswith(name)][:3]  # an abbreviation
            near = near or _ec_difflib.get_close_matches(name, self._ec_flags(), n=2, cutoff=0.6)
            todo = ("did you mean %s? run `%s --help` for all options" % (" or ".join(near), self.prog)
                    if near else self._ec_hint() + " for the options")
            self.fail("unknown option %s" % name, todo)

    # -- argparse hooks ------------------------------------------------------------------------------------
    def parse_known_args(self, args=None, namespace=None):
        argv = list(_ec_sys.argv[1:] if args is None else args)
        if not argv and self._ec_help_on_empty and self.prefix_chars:
            self.print_help(_ec_sys.stderr)
            _ec_sys.exit(2)
        self._ec_check_flags(argv)
        return super().parse_known_args(argv, namespace)

    def error(self, message):
        m = _ec_re.match(r"the following arguments are required: (.*)$", message)
        if m:
            self.print_help(_ec_sys.stderr)
            print(file=_ec_sys.stderr)
            self.fail("missing required argument: %s" % m.group(1), "see the usage above")
        m = _ec_re.match(r"unrecognized arguments: (.*)$", message)
        if m:
            self.fail("unexpected argument %s" % m.group(1).split()[0], self._ec_hint())
        m = _ec_re.match(r"argument (.+?): invalid choice: '?(.*?)'? \(choose from (.*)\)$", message)
        if m:
            names, bad, shown = m.groups()
            choices = [c.strip().strip("'") for c in shown.split(", ")]
            near = _ec_difflib.get_close_matches(bad, choices, n=2, cutoff=0.5)
            near = near or [c for c in choices if c.lower() == bad.lower()]
            lead = "did you mean %s? " % " or ".join("'%s'" % n for n in near) if near else ""
            self.fail("invalid value '%s' for %s" % (bad, names.split("/")[0]),
                      "%schoose from %s" % (lead, ", ".join(choices)))
        m = _ec_re.match(r"argument (.+?): expected (one argument|at least one argument|\d+ arguments?)$", message)
        if m:
            self.fail("%s needs a value" % m.group(1).split("/")[0], "for example `%s %s VALUE`; %s"
                      % (self.prog, m.group(1).split("/")[0], self._ec_hint()))
        m = _ec_re.match(r"argument (.+?): invalid (int|float|\w+) value: '?(.*?)'?$", message)
        if m:
            kind = {"int": "a whole number", "float": "a number"}.get(m.group(2), "a " + m.group(2))
            self.fail("invalid value '%s' for %s" % (m.group(3), m.group(1).split("/")[0]), "expected " + kind)
        m = _ec_re.match(r"argument (.+?): (.*)$", message)
        if m:
            self.fail("%s: %s" % (m.group(1).split("/")[0], m.group(2)), self._ec_hint())
        self.fail(message, self._ec_hint())
# END errant_cli


def main(argv=None):
    """Run the CLI; an unexpected exception is exit 3 with a message on stderr, never a traceback."""
    try:
        errant_selftest()
        return _main(argv)
    except Exception as e:  # noqa: BLE001 - contract: never exit 1 (findings) from a crash
        return errant_unexpected(TOOL, e)


def _main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)

    banner = None
    remote = None
    if args.remote:
        try:
            remote = parse_remote(args.remote)
        except ValueError:
            ap.fail("--remote '%s' is not HOST[:PORT]" % args.remote, "write it like server.example.com:22")
    try:
        if remote:
            try:
                banner, results = audit_remote(remote[0], remote[1], args.timeout)
            except (ValueError, OSError):
                errant_error(TOOL, "cannot scan %s: %s" % (args.remote, sys.exc_info()[1]),
                             "check the host and port, that sshd listens there, and --timeout")
                errant_legacy_exit(2, "unreachable target")
                return 2  # legacy: an unreachable server was always 2
        else:
            if args.live:
                text = get_live_config()
                path = "/etc/ssh/sshd_config"
            else:
                text = "\n".join(_read_with_includes(args.config))
                path = args.config
            cfg = parse_sshd_config(text)
            results = audit(cfg, args.profile)
            if not args.no_file_checks:
                results.extend(audit_files(path, cfg))
    except (ValueError, OSError, RuntimeError) as e:
        errant_error(TOOL, str(e), "check the path and its permissions; --live needs sshd installed and root")
        return 2  # legacy: unreadable config and `sshd -T` failure were always 2

    if args.html:
        try:
            with open(args.html, "w") as f:
                f.write(render_html(results))
        except OSError as e:
            errant_error(TOOL, "cannot write --html file: %s" % e, "check the directory exists and is writable")
            return 2

    snippet = fix_snippet(results) if args.fix else None
    if args.fix and args.fix != "-":
        try:
            with open(args.fix, "w") as f:
                f.write(snippet)
        except OSError as e:
            errant_error(TOOL, "cannot write --fix file: %s" % e, "check the directory exists and is writable")
            return 2

    fail_on = errant_fail_on(args.fail_on)
    if fail_on == "never":
        code = 0
    else:
        gate = SEVERITY_ORDER[fail_on.upper()]
        code = 1 if any(not r["pass"] and SEVERITY_ORDER[r["severity"]] <= gate for r in results) else 0

    if args.json:
        if not args.quiet:
            print(json.dumps({"schema_version": SCHEMA_VERSION, "tool": TOOL, "version": __version__,
                              "exit_code": code, "results": results}, indent=2))
    elif not args.quiet:
        if banner:
            print(f"Server: {banner}  ({args.remote})\n")
        print(render_text(results))

    if args.fix == "-":
        if args.json:
            print(snippet, end="", file=sys.stderr)
        elif not args.quiet:
            print("\n" + snippet, end="")
    return code


if __name__ == "__main__":
    sys.exit(main())
