"""Verify signatures with independent, off-the-shelf tools.

macOS ships LibreSSL as /usr/bin/openssl, which cannot verify Ed25519. We look
for a real OpenSSL 3 and fall back to Python `cryptography` if none is found.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_CANDIDATES = [
    "openssl",
    "/opt/homebrew/opt/openssl@3/bin/openssl",
    "/opt/homebrew/bin/openssl",
    "/usr/local/opt/openssl@3/bin/openssl",
    "/usr/local/bin/openssl",
]


def find_openssl3() -> str | None:
    for c in _CANDIDATES:
        path = shutil.which(c) if "/" not in c else (c if Path(c).exists() else None)
        if not path:
            continue
        try:
            out = subprocess.run([path, "version"], capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        if out.startswith("OpenSSL 3"):
            return path
    return None


def public_key_pem(public_key_bytes: bytes) -> bytes:
    return Ed25519PublicKey.from_public_bytes(public_key_bytes).public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def verify_with_stock_tool(public_key_bytes: bytes, msg: bytes, sig: bytes) -> tuple[bool, str, str]:
    """Returns (valid, tool_name, command_or_detail)."""
    openssl = find_openssl3()
    if openssl:
        with tempfile.TemporaryDirectory() as d:
            work = Path(d)
            (work / "group.pem").write_bytes(public_key_pem(public_key_bytes))
            (work / "msg").write_bytes(msg)
            (work / "sig").write_bytes(sig)
            cmd = ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", "group.pem", "-rawin",
                   "-in", "msg", "-sigfile", "sig"]
            out = subprocess.run([openssl] + cmd[1:], cwd=work, capture_output=True, text=True)
        return "Verified Successfully" in out.stdout, "OpenSSL", " ".join(cmd)
    try:
        Ed25519PublicKey.from_public_bytes(public_key_bytes).verify(sig, msg)
        return True, "Python cryptography (OpenSSL 3 not found)", "Ed25519PublicKey.verify()"
    except InvalidSignature:
        return False, "Python cryptography (OpenSSL 3 not found)", "Ed25519PublicKey.verify()"
