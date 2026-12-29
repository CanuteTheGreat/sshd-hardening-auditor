#!/usr/bin/env python3
"""Fixtures for ci/conformance.py (docs/CLI-STANDARD.md E8): prints one JSON line with the cases, then waits for stdin to close.
Local files and a closed localhost port only; no real server is contacted."""
import json
import os
import socket
import sys

work = sys.argv[1]
os.makedirs(work, exist_ok=True)
CLEAN = (
    "PermitRootLogin no\nPasswordAuthentication no\nPermitEmptyPasswords no\nX11Forwarding no\n"
    "MaxAuthTries 3\nClientAliveInterval 300\nLoginGraceTime 30\nPermitUserEnvironment no\n"
    "IgnoreRhosts yes\nHostbasedAuthentication no\nAllowTcpForwarding no\nUsePAM yes\n"
    "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,diffie-hellman-group16-sha512\n"
    "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\n"
    "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com\n"
    "LogLevel VERBOSE\nMaxSessions 4\nMaxStartups 10:30:60\nBanner /etc/issue.net\nStrictModes yes\n"
    "GSSAPIAuthentication no\nKbdInteractiveAuthentication no\nAllowGroups ssh-users\nClientAliveCountMax 3\n"
)

clean_path = os.path.join(work, "sshd_config.clean")
bad_path = os.path.join(work, "sshd_config.bad")
with open(clean_path, "w") as f:
    f.write(CLEAN)
with open(bad_path, "w") as f:
    f.write("PermitRootLogin yes\n")
s = socket.socket()
s.bind(("127.0.0.1", 0))
closed_port = s.getsockname()[1]
s.close()  # nothing listens here any more: the connection is refused
cases = {
    "clean": {"args": ["--no-file-checks", clean_path]},
    "findings": {"args": ["--no-file-checks", bad_path]},
    "bad_input": {"args": ["--no-file-checks", os.path.join(work, "does-not-exist.conf")]},
    "unreachable": {"args": ["--remote", "127.0.0.1:%d" % closed_port, "--timeout", "2"]},
}
print(json.dumps({"cases": cases}), flush=True)
sys.stdin.read()
