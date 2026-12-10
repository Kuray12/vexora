"""VEXORA AI-CARES CIT backend."""

from __future__ import annotations

import os
from pathlib import Path


def _version() -> str:
    """Release version: baked into the image (VEXORA_VERSION), else the repo VERSION file."""
    if v := os.environ.get("VEXORA_VERSION", "").strip():
        return v
    for parent in Path(__file__).resolve().parents:
        f = parent / "VERSION"
        if f.is_file():
            return f.read_text(encoding="utf-8").strip() + "-dev"
    return "0.0.0-dev"


__version__ = _version()
