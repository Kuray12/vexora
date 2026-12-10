"""Refresh the bundled ThreatDefence Agentic Attack Detections Sigma pack (maintainer tool).

    python release/update_agentic_rules.py                # latest commit on main
    python release/update_agentic_rules.py --ref v2.15.1  # a release tag or commit
    python release/update_agentic_rules.py --check        # report only; exit 1 if outdated
    python release/update_agentic_rules.py --force        # rebuild the pinned commit

What it does:
  1. resolves the ref to a commit and the latest upstream release tag (GitHub API);
  2. downloads the source archive of that commit over HTTPS;
  3. keeps only the Sigma rules under the manifest's ``includes`` paths;
  4. writes a deterministic zip (sorted names, fixed timestamps), the LICENSE, and the new
     release / commit / sha256 in ``manifest.json``; removes the previous zip;
  5. prints the rules added, removed and changed.

Review the diff and run the API tests (tests/test_sigma_library.py) before committing. The
pack ships inside the image; installations import it at their next upgrade
(``vexora import-sigma-library`` keeps the enable state of every rule).

Standard library only, so it also runs in CI. Set GITHUB_TOKEN to avoid API rate limits.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import io
import json
import os
import sys
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

REPO = "ThreatDefence/agentic-attack-detections"
API = f"https://api.github.com/repos/{REPO}"
PACK_DIR = (
    Path(__file__).resolve().parents[1]
    / "apps/api/vexora/threat_intelligence/detection/builtin/agentic"
)
GITHUB_HOSTS = ("api.github.com", "codeload.github.com")
MAX_ARCHIVE = 200 * 1024 * 1024
RULE_SUFFIXES = (".yml", ".yaml")


def _get(url: str, limit: int = 10 * 1024 * 1024) -> bytes:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in GITHUB_HOSTS:
        raise SystemExit(f"refusing to fetch {url}: only https://{'|'.join(GITHUB_HOSTS)}")
    headers = {
        "User-Agent": "vexora-release-tool",
        "Accept": "application/vnd.github+json",
    }
    if token := os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)  # noqa: S310
    # https only (checked above); certificate verification is urllib's default
    with urllib.request.urlopen(request, timeout=60) as r:  # noqa: S310
        data = r.read(limit + 1)
    if len(data) > limit:
        raise SystemExit(f"{url}: response larger than {limit} bytes")
    return data


def _json(url: str) -> object:
    return json.loads(_get(url))


def resolve(ref: str) -> tuple[str, str, str]:
    """(commit sha, commit date YYYY-MM-DD, latest release tag without 'v')."""
    commit = _json(f"{API}/commits/{ref}")
    assert isinstance(commit, dict)
    sha, date = commit["sha"], commit["commit"]["committer"]["date"][:10]
    latest = _json(f"{API}/releases/latest")
    assert isinstance(latest, dict)
    return sha, date, str(latest["tag_name"]).lstrip("v")


def _selected(path: str, includes: list[str]) -> bool:
    return path.endswith(RULE_SUFFIXES) and any(
        fnmatch.fnmatch(path, f"{inc}/*") or path.startswith(f"{inc}/") for inc in includes
    )


def extract_rules(archive: bytes, includes: list[str]) -> tuple[dict[str, bytes], bytes]:
    """Sigma rule files (repo-relative path → bytes) and the LICENSE from a GitHub archive."""
    rules: dict[str, bytes] = {}
    license_text = b""
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        for info in z.infolist():
            if info.is_dir():
                continue
            _, _, path = info.filename.partition("/")  # drop "<repo>-<sha>/"
            if path == "LICENSE":
                license_text = z.read(info)
            elif _selected(path, includes):
                rules[path] = z.read(info)
    if not rules or not license_text:
        raise SystemExit("the archive has no Sigma rules or no LICENSE: layout changed upstream?")
    return rules, license_text


def build_zip(rules: dict[str, bytes], license_text: bytes, date: str) -> bytes:
    """The rules plus the MIT licence text, which must travel with every copy.

    Same input → same bytes (and same sha256).
    """
    y, m, d = (int(p) for p in date.split("-"))
    files = {"LICENSE": license_text, **rules}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for path in sorted(files):
            info = zipfile.ZipInfo(path, date_time=(y, m, d, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, files[path])
    return buf.getvalue()


def current_rules(manifest: dict[str, object]) -> dict[str, bytes]:
    path = PACK_DIR / str(manifest["file"])
    if not path.exists():
        return {}
    with zipfile.ZipFile(path) as z:
        return {n: z.read(n) for n in z.namelist() if n.endswith(RULE_SUFFIXES)}


def _text(data: bytes) -> bytes:
    """Content without line-ending differences (older packs were built with CRLF)."""
    return data.replace(b"\r\n", b"\n")


def report(old: dict[str, bytes], new: dict[str, bytes]) -> None:
    added = sorted(new.keys() - old.keys())
    removed = sorted(old.keys() - new.keys())
    changed = sorted(p for p in new.keys() & old.keys() if _text(new[p]) != _text(old[p]))
    print(f"rule files: {len(old)} -> {len(new)}")
    for label, paths in (("added", added), ("removed", removed), ("changed", changed)):
        print(f"  {label}: {len(paths)}")
        for p in paths:
            print(f"    {p}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--ref", default="main", help="branch, tag or commit (default: main)")
    ap.add_argument("--check", action="store_true", help="report only; exit 1 if outdated")
    ap.add_argument("--force", action="store_true", help="rebuild even when up to date")
    args = ap.parse_args()

    manifest_path = PACK_DIR / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    sha, date, release = resolve(args.ref)
    short = sha[:7]
    print(f"bundled: {manifest['release']}  upstream {args.ref}: {release}-{short} ({date})")
    if manifest["commit"] == sha and not args.force:
        print("already up to date")
        return 0
    if args.check:
        return 1

    archive = _get(f"https://codeload.github.com/{REPO}/zip/{sha}", limit=MAX_ARCHIVE)
    rules, license_text = extract_rules(archive, list(manifest["includes"]))
    report(current_rules(manifest), rules)

    data = build_zip(rules, license_text, date)
    old_file = PACK_DIR / str(manifest["file"])
    new_file = PACK_DIR / f"agentic_attack_detections_sigma-{short}.zip"
    new_file.write_bytes(data)
    if old_file != new_file and old_file.exists():
        old_file.unlink()
    (PACK_DIR / str(manifest["license_file"])).write_bytes(license_text)
    manifest.update(
        release=f"{release}-{short}",
        file=new_file.name,
        sha256=hashlib.sha256(data).hexdigest(),
        commit=sha,
    )
    manifest_path.write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(f"wrote {new_file.name} ({len(data)} bytes) and manifest.json")
    print("next: run tests/test_sigma_library.py, review, add a CHANGELOG line, commit")
    return 0


if __name__ == "__main__":
    sys.exit(main())
