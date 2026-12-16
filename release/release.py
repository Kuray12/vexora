"""VEXORA release tool (run by Clarus-IT, never on a client).

    uv run --directory apps/api python ../../release/release.py <command> ...

  keygen  --out DIR                       new Ed25519 release key (private stays offline)
  build   --version X --registry R [--push]  build api/web/updater images, write manifest
  sign    --version X --key PEM [--severity security|bugfix|feature] [--min 1.0.0]
  feed    --version X --channel stable|beta [--key PEM] [--valid-days 14]
                                          add the signed release to dist/feeds/<ch>.json
  refresh --channel stable|beta --key PEM [--valid-days 14]
                                          re-sign the feed's freshness statement only

With --key the feed carries a signed freshness statement (issued_at / expires): clients
refuse an expired or rolled-back feed, so re-publish (``refresh``) before it expires.
Without --key the feed works as before and clients show a warning.
  bundle  --version X                     offline bundle for air-gapped clients

Outputs go to dist/<version>/ (git-ignored). Publish dist/feeds/*.json to the update URL
(any static HTTPS host) and push the images to the registry the clients pull from.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tarfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "apps" / "api"))
from vexora.core.system import releases  # noqa: E402

DIST = ROOT / "dist"
APPS = {"api": ROOT / "apps" / "api", "web": ROOT / "apps" / "web",
        "updater": ROOT / "apps" / "updater"}


def sh(*cmd: str) -> str:
    print("+", " ".join(cmd))
    p = subprocess.run(  # noqa: S603
        cmd, check=True, capture_output=True, encoding="utf-8", errors="replace"
    )
    return (p.stdout or "").strip()


def notes_for(version: str) -> tuple[str, str]:
    """(summary, notes) from the CHANGELOG section of this version."""
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    m = re.search(rf"^## \[?{re.escape(version)}\]?.*?$(.*?)(?=^## |\Z)", text, re.S | re.M)
    if not m:
        raise SystemExit(f"CHANGELOG.md has no section for {version}")
    body = m.group(1).strip()
    first = next((ln.lstrip("-* ").strip() for ln in body.splitlines() if ln.strip()
                  and not ln.startswith("#") and not ln.lower().startswith("severity:")),
                 f"VEXORA {version}")
    # The notes shown under the summary: without the Severity line and the summary itself.
    rest = [ln for ln in body.splitlines() if not ln.strip().lower().startswith("severity:")]
    notes = "\n".join(rest).strip()
    if notes.startswith(first):
        notes = notes[len(first):].strip()
    return first[:500], notes[:20_000]


def severity_for(version: str) -> str:
    """'Severity: security|bugfix|feature' line in the version's CHANGELOG section."""
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    sec = re.search(rf"^## \[?{re.escape(version)}\]?.*?$(.*?)(?=^## |\Z)", text, re.S | re.M)
    m = re.search(r"(?im)^\W*severity:\s*(security|bugfix|feature)", sec.group(1) if sec else "")
    return m.group(1).lower() if m else "feature"


def cmd_keygen(a: argparse.Namespace) -> None:
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    pem, pub = releases.keygen()
    (out / "vexora-release.key.pem").write_text(pem, encoding="utf-8")
    (out / "vexora-release.pub").write_text(pub + "\n", encoding="utf-8")
    print(f"private key: {out / 'vexora-release.key.pem'}  (keep offline / in a vault)")
    print(f"public key (commit to apps/api/vexora/core/system/release_keys/): {pub}")


def cmd_build(a: argparse.Namespace) -> None:
    version = (ROOT / "VERSION").read_text().strip()
    if a.version != version:
        raise SystemExit(f"VERSION file says {version}; bump it first")
    summary, notes = notes_for(version)
    images = {}
    for name, ctx in APPS.items():
        ref = f"{a.registry.rstrip('/')}/vexora-{name}:{version}"
        sh("docker", "build", "--build-context", f"repo={ROOT}", "--build-arg",
           f"VEXORA_VERSION={version}", "-t", ref, str(ctx))
        if a.push:
            sh("docker", "push", ref)
        images[name] = {"ref": ref, "id": sh("docker", "image", "inspect", "--format",
                                             "{{.Id}}", ref)}
    manifest = {"schema_version": 1, "product": "vexora", "version": version,
                "channel": "stable", "released_at": datetime.now(UTC).date().isoformat(),
                "min_upgrade_from": "0.0.0", "severity": "feature", "summary": summary,
                "notes": notes, "images": images}
    d = DIST / version
    d.mkdir(parents=True, exist_ok=True)
    (d / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"wrote {d / 'manifest.json'}")


def cmd_sign(a: argparse.Namespace) -> None:
    d = DIST / a.version
    manifest = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
    manifest["severity"] = a.severity or severity_for(a.version)
    manifest["min_upgrade_from"] = a.min
    manifest["channel"] = a.channel
    signed = releases.sign(manifest, Path(a.key).read_text(encoding="utf-8"))
    (d / "release.json").write_text(json.dumps(signed, indent=2), encoding="utf-8")
    print(f"signed with key {signed['key_id']} -> {d / 'release.json'}")


def cmd_feed(a: argparse.Namespace) -> None:
    signed = json.loads((DIST / a.version / "release.json").read_text(encoding="utf-8"))
    m = releases.verify(signed)  # only publish what a client would accept
    try:  # the feed file is not signed: a client trusts only the signed manifest channel
        releases.check_channel(m, a.channel)
    except releases.ReleaseError as exc:
        raise SystemExit(f"refusing to add it to the {a.channel} feed: {exc}") from exc
    feeds = DIST / "feeds"
    feeds.mkdir(parents=True, exist_ok=True)
    path = feeds / f"{a.channel}.json"
    feed = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"releases": []}
    rest = [r for r in feed["releases"] if r["manifest"]["version"] != a.version]
    feed = {"channel": a.channel, "updated_at": datetime.now(UTC).isoformat(),
            "releases": [signed, *rest][:20]}
    _write_feed(path, feed, a)
    print(f"{path}: {len(feed['releases'])} release(s); publish it to <feed URL>/{a.channel}.json")


def _write_feed(path: Path, feed: dict, a: argparse.Namespace) -> None:
    feed.pop("freshness", None)
    if a.key:
        feed["freshness"] = releases.sign_feed(
            a.channel, Path(a.key).read_text(encoding="utf-8"), a.valid_days
        )
        print(f"freshness statement valid until {feed['freshness']['statement']['expires']}")
    else:
        print("warning: no --key, the feed carries no signed freshness statement")
    path.write_text(json.dumps(feed, indent=2), encoding="utf-8")


def cmd_refresh(a: argparse.Namespace) -> None:
    path = DIST / "feeds" / f"{a.channel}.json"
    if not path.exists():
        raise SystemExit(f"{path} does not exist")
    feed = json.loads(path.read_text(encoding="utf-8"))
    feed["updated_at"] = datetime.now(UTC).isoformat()
    _write_feed(path, feed, a)
    print(f"{path}: publish it to <feed URL>/{a.channel}.json")


def cmd_bundle(a: argparse.Namespace) -> None:
    d = DIST / a.version
    signed = json.loads((d / "release.json").read_text(encoding="utf-8"))
    m = releases.verify(signed)
    images = d / "images.tar"
    sh("docker", "save", "-o", str(images), *[i.ref for i in m.images.values()])
    out = d / f"vexora-{a.version}-offline.tar"
    with tarfile.open(out, "w") as tar:
        tar.add(d / "release.json", arcname="release.json")
        tar.add(images, arcname="images.tar")
    images.unlink()
    print(f"offline bundle: {out} (upload it in Administration -> System & Updates)")


def main() -> None:
    p = argparse.ArgumentParser(prog="release.py")
    sub = p.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen")
    k.add_argument("--out", required=True)
    b = sub.add_parser("build")
    b.add_argument("--version", required=True)
    b.add_argument("--registry", required=True)
    b.add_argument("--push", action="store_true")
    s = sub.add_parser("sign")
    s.add_argument("--version", required=True)
    s.add_argument("--key", required=True)
    s.add_argument("--severity", choices=["security", "bugfix", "feature"], default=None,
                   help="default: the 'Severity:' line of the CHANGELOG section")
    s.add_argument("--min", default="0.0.0", help="oldest version that may upgrade directly")
    s.add_argument("--channel", choices=["stable", "beta"], default="stable")
    f = sub.add_parser("feed")
    f.add_argument("--version", required=True)
    f.add_argument("--channel", choices=["stable", "beta"], default="stable")
    f.add_argument("--key", default=None, help="release key: sign the feed freshness")
    f.add_argument("--valid-days", type=int, default=releases.FEED_DEFAULT_VALID_DAYS)
    r = sub.add_parser("refresh")
    r.add_argument("--channel", choices=["stable", "beta"], default="stable")
    r.add_argument("--key", required=True)
    r.add_argument("--valid-days", type=int, default=releases.FEED_DEFAULT_VALID_DAYS)
    o = sub.add_parser("bundle")
    o.add_argument("--version", required=True)
    a = p.parse_args()
    {"keygen": cmd_keygen, "build": cmd_build, "sign": cmd_sign, "feed": cmd_feed,
     "refresh": cmd_refresh, "bundle": cmd_bundle}[a.cmd](a)


if __name__ == "__main__":
    main()
