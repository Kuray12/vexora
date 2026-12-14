from __future__ import annotations

import importlib

import vexora


def test_version_from_image_has_no_dev_suffix(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    release = (vexora.Path(vexora.__file__).resolve().parents[3] / "VERSION").read_text().strip()
    monkeypatch.delenv("VEXORA_VERSION", raising=False)
    monkeypatch.setenv("VEXORA_IMAGE", "1")
    assert vexora._version() == release
    monkeypatch.delenv("VEXORA_IMAGE")
    assert vexora._version() == f"{release}-dev"
    monkeypatch.setenv("VEXORA_VERSION", "9.9.9")
    assert vexora._version() == "9.9.9"
    importlib.reload(vexora)
