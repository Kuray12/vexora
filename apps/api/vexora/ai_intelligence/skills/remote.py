"""Import SKILL.md skills from skills.sh or GitHub links.

skills.sh is a directory: every skill on it lives in a GitHub repository
(``https://skills.sh/{owner}/{repo}/{skill}`` = ``npx skills add owner/repo``). VEXORA resolves
the link to that repository and reads the files from GitHub at a pinned commit.

Safety:
- only ``api.github.com`` and ``raw.githubusercontent.com`` are contacted (no arbitrary URLs),
  over verified TLS, with size limits;
- only Markdown/text files of the skill folder and the repository licence are read; scripts
  and binaries are never downloaded;
- the import is pinned to the commit it was read from (recorded with the skill), and the
  skill is installed **disabled**: an administrator reviews it before enabling it.
"""

from __future__ import annotations

import base64
import io
import re
import zipfile
from dataclasses import dataclass
from typing import Any

import httpx

API = "https://api.github.com"
RAW = "https://raw.githubusercontent.com"
MAX_FILE = 200_000
MAX_FILES = 25
NAME = r"[A-Za-z0-9_.-]{1,100}"


class RemoteError(Exception):
    pass


@dataclass
class Source:
    owner: str
    repo: str
    skill: str | None = None  # skill folder name (skills.sh) or None
    path: str | None = None  # path of SKILL.md (GitHub link) or None
    ref: str | None = None


def parse_source(text: str) -> Source:
    t = text.strip().rstrip("/")
    m = re.fullmatch(rf"https?://(?:www\.)?skills\.sh/({NAME})/({NAME})(?:/({NAME}))?", t)
    if m:
        return Source(m[1], m[2], skill=m[3])
    m = re.fullmatch(rf"https?://github\.com/({NAME})/({NAME})(?:/(?:blob|tree)/({NAME})/(.+))?", t)
    if m:
        return Source(m[1], m[2], path=_skill_md_path(m[4]) if m[4] else None, ref=m[3])
    m = re.fullmatch(rf"https?://raw\.githubusercontent\.com/({NAME})/({NAME})/({NAME})/(.+)", t)
    if m:
        return Source(m[1], m[2], path=_skill_md_path(m[4]), ref=m[3])
    m = re.fullmatch(rf"({NAME})/({NAME})(?:/({NAME}))?", t)
    if m:
        return Source(m[1], m[2], skill=m[3])
    raise RemoteError(
        "Use a skills.sh link (https://skills.sh/owner/repo/skill), a GitHub link, or owner/repo"
    )


def _skill_md_path(p: str) -> str:
    p = p.strip("/")
    if ".." in p.split("/"):
        raise RemoteError("invalid path")
    return p if p.upper().endswith("SKILL.MD") else f"{p}/SKILL.md"


async def _get(client: httpx.AsyncClient, url: str, *, raw: bool = False) -> Any:
    r = await client.get(url)
    if r.status_code == 404:
        raise RemoteError("not found on GitHub (private repository, wrong name or path?)")
    if r.status_code in (403, 429):
        raise RemoteError("GitHub rate limit reached; try again in a few minutes")
    if r.status_code >= 400:
        raise RemoteError(f"GitHub returned HTTP {r.status_code}")
    if len(r.content) > (MAX_FILE if raw else 5_000_000):
        raise RemoteError("file too large")
    return r.text if raw else r.json()


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=20,
        follow_redirects=False,
        headers={"User-Agent": "VEXORA-skill-import", "Accept": "application/vnd.github+json"},
    )


async def _tree(client: httpx.AsyncClient, s: Source) -> tuple[str, list[str]]:
    ref = s.ref or (await _get(client, f"{API}/repos/{s.owner}/{s.repo}"))["default_branch"]
    commit = (await _get(client, f"{API}/repos/{s.owner}/{s.repo}/commits/{ref}"))["sha"]
    tree = await _get(client, f"{API}/repos/{s.owner}/{s.repo}/git/trees/{commit}?recursive=1")
    paths = [x["path"] for x in tree.get("tree", []) if x.get("type") == "blob"]
    return commit, paths


async def list_skills(text: str) -> dict[str, Any]:
    """Every SKILL.md in the repository behind a skills.sh / GitHub link."""
    s = parse_source(text)
    async with _client() as client:
        commit, paths = await _tree(client, s)
    skills = [
        {"path": p, "name": p.rsplit("/", 2)[-2] if "/" in p else s.repo}
        for p in paths
        if p.split("/")[-1].upper() == "SKILL.MD"
    ]
    return {
        "repo": f"{s.owner}/{s.repo}",
        "commit": commit,
        "skills": skills,
        "selected": _pick(s, [x["path"] for x in skills]),
    }


def _pick(s: Source, md_paths: list[str]) -> str | None:
    if s.path:
        return s.path if s.path in md_paths else None
    if s.skill:
        hits = [p for p in md_paths if p.lower().endswith(f"/{s.skill.lower()}/skill.md")]
        return hits[0] if hits else None
    return md_paths[0] if len(md_paths) == 1 else None


async def fetch(text: str, path: str | None = None) -> dict[str, Any]:
    """The skill folder (Markdown only) and repository licence, as a zip for the SKILL.md parser."""
    s = parse_source(text)
    async with _client() as client:
        commit, paths = await _tree(client, s)
        md_paths = [p for p in paths if p.split("/")[-1].upper() == "SKILL.MD"]
        chosen = path if path in md_paths else _pick(s, md_paths)
        if not chosen:
            raise RemoteError("no SKILL.md found for that skill; pick one from the repository list")
        folder = chosen.rsplit("/", 1)[0] if "/" in chosen else ""
        files = [
            p
            for p in paths
            if (not folder or p.startswith(folder + "/"))
            and p.lower().endswith((".md", ".markdown", ".txt"))
            and p.count("/") - (folder.count("/") + 1 if folder else 0) <= 2
        ][:MAX_FILES]
        licence = next((p for p in paths if re.fullmatch(r"(?i)licen[cs]e(\.md|\.txt)?", p)), None)
        if licence and licence not in files:
            files.append(licence)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for p in files:
                content = await _get(client, f"{RAW}/{s.owner}/{s.repo}/{commit}/{p}", raw=True)
                name = p[len(folder) + 1 :] if folder and p.startswith(folder + "/") else p
                z.writestr("LICENSE.txt" if p == licence else name, content)
    return {
        "zip_b64": base64.b64encode(buf.getvalue()).decode(),
        "provenance": {
            "repo": f"{s.owner}/{s.repo}",
            "commit": commit,
            "path": chosen,
            "source_url": f"https://github.com/{s.owner}/{s.repo}/blob/{commit}/{chosen}",
            "imported_from": text.strip()[:300],
        },
        "files": files,
    }
