"""Shared paths and helpers for the multi-process release-signing app."""

from __future__ import annotations

import io
import os
from pathlib import Path

from flask import send_from_directory
from rich.console import Console

ROOT = Path(__file__).resolve().parent.parent
STATIC = Path(__file__).resolve().parent / "static"
RELEASES = Path(os.environ.get("FROST_RELEASES", ROOT / "examples"))     # source trees maintainers review
WORKSPACE = Path(os.environ.get("FROST_WORKSPACE", ROOT / "workspace"))  # keys, signed bundles, mirror

_OFFSET = int(os.environ.get("FROST_PORT_OFFSET", "0"))  # shift all ports if 8400/8500 are taken
COORDINATOR_PORT = 8400 + _OFFSET
PORTAL_PORT = 8500 + _OFFSET
MAINTAINER_PORTS = {1: 8501 + _OFFSET, 2: 8502 + _OFFSET, 3: 8503 + _OFFSET}
THRESHOLD, N = 2, 3


def keys_dir() -> Path:
    return WORKSPACE / "keys"


def out_dir() -> Path:
    return WORKSPACE / "signed"


def mirror_dir() -> Path:
    return WORKSPACE / "mirror"


def rel(p: Path) -> str:
    """Path relative to the repo, for display."""
    try:
        return str(Path(p).resolve().relative_to(ROOT))
    except ValueError:
        return str(p)


def safe_child(base: Path, name: str) -> Path:
    """Resolve base/name and refuse anything that escapes base."""
    p = (base / name).resolve()
    if base.resolve() not in p.parents and p != base.resolve():
        raise ValueError("path escapes its folder")
    return p


def release_sources() -> list[str]:
    return sorted(d.name for d in RELEASES.iterdir() if d.is_dir() and not d.name.startswith("."))


def silence_terminal_output() -> None:
    """The protocol code prints progress for the CLI; keep it out of server logs."""
    from demo import ui
    ui.console = Console(file=io.StringIO())
    ui.PAUSE = False


def serve_page(name: str):
    return send_from_directory(STATIC, name)
