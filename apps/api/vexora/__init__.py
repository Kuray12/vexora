"""VEXORA AI-CARES CIT backend."""

from __future__ import annotations

import os
from pathlib import Path


def _version() -> str:
    """Release version: baked into the image (VEXORA_VERSION), else the repo VERSION file.

    A container image built from a release checkout (Quick Install: docker compose up --build)
    reports the VERSION file as is; only code run straight from a checkout, outside an
    image, is marked "-dev".
    """
    if v := os.environ.get("VEXORA_VERSION", "").strip():
        return v
    in_image = os.environ.get("VEXORA_IMAGE", "") == "1"
    for parent in Path(__file__).resolve().parents:
        f = parent / "VERSION"
        if f.is_file():
            v = f.read_text(encoding="utf-8").strip()
            return v if in_image else f"{v}-dev"
    return "0.0.0-dev"


__version__ = _version()
