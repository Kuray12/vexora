"""Lookalike domain candidates for an official domain, and helpers to compare names.

Generates the variations attackers register for phishing and impersonation: typos,
look-alike characters (ASCII and IDN), added words, hyphens and other top-level domains.
"""

from __future__ import annotations

import re

# Second-level suffixes treated as one public suffix (the common ones in our region).
MULTI_SUFFIXES = frozenset(
    {
        "co.id", "web.id", "my.id", "biz.id", "ac.id", "or.id", "go.id", "sch.id", "net.id",
        "ponpes.id", "mil.id", "desa.id",
        "co.uk", "org.uk", "com.au", "net.au", "com.sg", "com.my", "co.jp", "co.kr",
        "com.br", "com.cn", "co.in", "co.za", "com.ph", "com.vn", "co.th", "com.hk",
    }
)  # fmt: skip
TLDS = (
    "com", "net", "org", "co", "io", "id", "co.id", "web.id", "my.id", "biz.id", "info",
    "biz", "xyz", "online", "site", "app", "shop", "top", "store", "tech", "cloud", "live",
    "vip", "me", "cc", "link", "click", "support", "services",
)  # fmt: skip
AFFIXES = (
    "login", "secure", "support", "account", "verify", "online", "portal", "mail",
    "webmail", "id", "official", "help", "update", "sso", "auth", "admin", "pay",
    "billing", "my", "web", "app", "cs", "service",
)  # fmt: skip
ROWS = ("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm")
ASCII_GLYPHS = {
    "o": ("0",), "0": ("o",), "l": ("1", "i"), "i": ("1", "l"), "1": ("l", "i"),
    "m": ("rn", "nn"), "w": ("vv",), "d": ("cl",), "e": ("3",), "a": ("4",), "s": ("5",),
    "g": ("9", "q"), "b": ("8",), "u": ("v",), "v": ("u",), "n": ("m",), "rn": ("m",),
}  # fmt: skip
# Cyrillic letters that render like Latin ones (escaped so the source stays unambiguous).
IDN_GLYPHS = {
    "a": "\u0430", "c": "\u0441", "e": "\u0435", "i": "\u0456", "j": "\u0458",
    "o": "\u043e", "p": "\u0440", "s": "\u0455", "x": "\u0445", "y": "\u0443",
}  # fmt: skip
VOWELS = "aeiou"
LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
MAX_CANDIDATES = 2500


def _neighbours() -> dict[str, str]:
    out: dict[str, str] = {}
    for r, row in enumerate(ROWS):
        for c, ch in enumerate(row):
            near = set()
            for rr in (r - 1, r, r + 1):
                if 0 <= rr < len(ROWS):
                    for cc in (c - 1, c, c + 1):
                        if 0 <= cc < len(ROWS[rr]) and ROWS[rr][cc] != ch:
                            near.add(ROWS[rr][cc])
            out[ch] = "".join(sorted(near))
    return out


NEAR = _neighbours()


def valid_domain(d: str) -> bool:
    return bool(DOMAIN_RE.match(d))


def split(domain: str) -> tuple[str, str]:
    """'login.example.co.id' -> ('login.example', 'co.id')."""
    parts = domain.lower().strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_SUFFIXES:
        return ".".join(parts[:-2]), ".".join(parts[-2:])
    return ".".join(parts[:-1]), parts[-1]


def registrable(name: str) -> str | None:
    """The registered domain of a host name, e.g. 'a.b.example.co.id' -> 'example.co.id'."""
    name = name.strip().lower().lstrip("*.").rstrip(".")
    if not valid_domain(name):
        return None
    head, suffix = split(name)
    if not head:
        return None
    return f"{head.rsplit('.', 1)[-1]}.{suffix}"


def is_official(domain: str, official: list[str]) -> bool:
    return any(domain == o or domain.endswith("." + o) for o in official)


def distance(a: str, b: str) -> int:
    """Optimal string alignment distance (edits incl. adjacent swaps)."""
    if a == b:
        return 0
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


def _label_variants(label: str) -> dict[str, str]:
    """Typo and look-alike variants of one label -> technique."""
    out: dict[str, str] = {}

    def add(v: str, tech: str) -> None:
        if v != label and v not in out:
            out[v] = tech

    n = len(label)
    for i in range(n):
        add(label[:i] + label[i + 1 :], "omission")
        add(label[:i] + label[i] + label[i:], "repetition")
        if i < n - 1 and label[i] != label[i + 1]:
            add(label[:i] + label[i + 1] + label[i] + label[i + 2 :], "transposition")
        for ch in NEAR.get(label[i], ""):
            add(label[:i] + ch + label[i + 1 :], "replacement")
            add(label[:i] + ch + label[i:], "insertion")
        if label[i] in VOWELS:
            for v in VOWELS:
                add(label[:i] + v + label[i + 1 :], "vowel-swap")
        if 0 < i:
            add(label[:i] + "-" + label[i:], "hyphenation")
    for src, alts in ASCII_GLYPHS.items():
        start = label.find(src)
        while start != -1:
            for alt in alts:
                add(label[:start] + alt + label[start + len(src) :], "homoglyph")
            start = label.find(src, start + 1)
    for ch in "abcdefghijklmnopqrstuvwxyz0123456789":
        add(label + ch, "addition")
    for w in AFFIXES:
        add(f"{label}-{w}", "brand+word")
        add(f"{w}-{label}", "brand+word")
        add(f"{label}{w}", "brand+word")
        add(f"{w}{label}", "brand+word")
    return out


def _idn_variants(label: str) -> dict[str, str]:
    """Single-character IDN homoglyphs, punycode -> unicode form."""
    out: dict[str, str] = {}
    for i, ch in enumerate(label):
        glyph = IDN_GLYPHS.get(ch)
        if not glyph:
            continue
        uni = label[:i] + glyph + label[i + 1 :]
        try:
            out[uni.encode("idna").decode("ascii")] = uni
        except UnicodeError:
            continue
    return out


def candidates(official: str) -> dict[str, tuple[str, str | None]]:
    """Lookalike domains of an official domain -> (technique, unicode display or None)."""
    head, suffix = split(official)
    label = head.rsplit(".", 1)[-1]
    out: dict[str, tuple[str, str | None]] = {}

    def add(domain: str, tech: str, display: str | None = None) -> None:
        if domain != official and domain not in out and len(out) < MAX_CANDIDATES:
            out[domain] = (tech, display)

    for tld in TLDS:
        if tld != suffix:
            add(f"{label}.{tld}", "tld-swap")
    variants = _label_variants(label)
    for v, tech in variants.items():
        if LABEL_RE.match(v):
            add(f"{v}.{suffix}", tech)
    for puny, uni in _idn_variants(label).items():
        add(f"{puny}.{suffix}", "idn-homoglyph", f"{uni}.{suffix}")
    # the strongest variants are also registered under .com
    for v, tech in variants.items():
        if tech in ("omission", "transposition", "homoglyph", "brand+word") and LABEL_RE.match(v):
            add(f"{v}.com", tech)
    return out


def ct_match(name: str, labels: list[str], keywords: list[str]) -> str | None:
    """Why a certificate host name looks like the brand, or None."""
    dom = registrable(name)
    if dom is None:
        return None
    head = split(dom)[0]
    for lb in labels:
        if len(lb) >= 5 and 0 < distance(head, lb) <= 2:
            return "ct-typo"
        if len(lb) >= 4 and lb in head and head != lb:
            return "ct-brand-name"
        if head == lb:
            return "ct-tld-swap"
    for kw in keywords:
        if len(kw) >= 4 and kw in name.lower().replace("-", ""):
            return "ct-keyword"
    return None


def defang(domain: str) -> str:
    """'evil.com' -> 'evil[.]com', so the name is never a clickable link in messages."""
    return domain.replace(".", "[.]")
