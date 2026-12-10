"""Outbound-data policy: replace sensitive values with stable placeholders.

Known entity values (users, hosts, IPs, domains, URLs, e-mail addresses) are
replaced everywhere in the evidence, including raw log excerpts, and any
remaining IPv4 / e-mail addresses are caught by pattern. The mapping lives in
memory for one gateway call only; model output is mapped back afterwards.
"""

from __future__ import annotations

import re
from typing import Any

IPV4 = re.compile(
    r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\d.])"
)
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PLACEHOLDER = re.compile(r"<(USER|HOST|IP|DOMAIN|URL|EMAIL)_(\d+)>")
# Models sometimes drop the angle brackets or change the case ("HOST_1", "user_3"); only
# placeholders issued in this call are mapped back, so unrelated text is left alone.
LOOSE = re.compile(
    r"<?(?<![A-Za-z0-9_])(USER|HOST|IP|DOMAIN|URL|EMAIL)_(\d+)(?![A-Za-z0-9_])>?", re.IGNORECASE
)
TYPE_PREFIX = {
    "user": "USER",
    "host": "HOST",
    "ip": "IP",
    "domain": "DOMAIN",
    "url": "URL",
    "email": "EMAIL",
}
# Too generic to replace safely inside free text.
SKIP_VALUES = {"root", "admin", "system", "localhost", "-", "n/a", "unknown"}


class Pseudonymizer:
    def __init__(self) -> None:
        self._forward: dict[str, str] = {}  # lower(value) -> placeholder
        self._reverse: dict[str, str] = {}  # placeholder -> original value
        self._counters: dict[str, int] = {}
        self._rx: re.Pattern[str] | None = None
        self._rx_keys = -1

    @property
    def count(self) -> int:
        return len(self._reverse)

    def _placeholder(self, prefix: str, value: str) -> str:
        key = value.lower()
        if key not in self._forward:
            self._counters[prefix] = self._counters.get(prefix, 0) + 1
            ph = f"<{prefix}_{self._counters[prefix]}>"
            self._forward[key] = ph
            self._reverse[ph] = value
        return self._forward[key]

    def register(self, entity_type: str, value: str) -> None:
        prefix = TYPE_PREFIX.get(entity_type)
        v = (value or "").strip()
        if prefix and len(v) >= 3 and v.lower() not in SKIP_VALUES:
            self._placeholder(prefix, v)

    def _known(self) -> re.Pattern[str] | None:
        """One pattern for every registered value, longest first, whole tokens only.

        A single pass matters: replacing values one by one let a short value such as the
        user name "user" rewrite the placeholders already inserted ("<USER_1>" became
        "<<USER_6>_1>"), and plain substrings masked words ("test" inside "latest").
        """
        if not self._forward:
            return None
        if self._rx_keys != len(self._forward):
            alt = "|".join(re.escape(k) for k in sorted(self._forward, key=len, reverse=True))
            self._rx = re.compile(rf"(?<![A-Za-z0-9_.@-])(?:{alt})(?![A-Za-z0-9_@-])", re.I)
            self._rx_keys = len(self._forward)
        return self._rx

    def _mask_text(self, text: str) -> str:
        rx = self._known()
        if rx is not None:
            text = rx.sub(lambda m: self._forward[m.group(0).lower()], text)
        text = EMAIL.sub(lambda m: self._placeholder("EMAIL", m.group(0)), text)
        return IPV4.sub(lambda m: self._placeholder("IP", m.group(0)), text)

    def mask(self, value: Any) -> Any:
        if isinstance(value, str):
            return self._mask_text(value)
        if isinstance(value, list):
            return [self.mask(v) for v in value]
        if isinstance(value, dict):
            return {k: self.mask(v) for k, v in value.items()}
        return value

    def unmask(self, value: Any) -> Any:
        if isinstance(value, str):
            return LOOSE.sub(
                lambda m: self._reverse.get(f"<{m.group(1).upper()}_{m.group(2)}>", m.group(0)),
                value,
            )
        if isinstance(value, list):
            return [self.unmask(v) for v in value]
        if isinstance(value, dict):
            return {k: self.unmask(v) for k, v in value.items()}
        return value
