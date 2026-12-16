"""Read-only guards for native SIEM query languages that could otherwise change data.

SPL can write (outputlookup, collect, delete), send (sendemail, map + REST) or run scripts, so
only an allowlist of transforming/reporting commands is accepted, without subsearches or macros,
and VEXORA always adds the index and the time window itself.

AQL (QRadar Ariel) cannot modify data, but the query must be a single SELECT over events or
flows; VEXORA adds the LIMIT and the time window (LAST n MINUTES).
"""

from __future__ import annotations

import re

from vexora.integrations.connectors.base import ConnectorError

_QUOTED = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"")

SPL_COMMANDS = frozenset(
    {
        "search", "where", "stats", "eventstats", "streamstats", "timechart", "chart", "table",
        "fields", "rename", "sort", "head", "tail", "dedup", "eval", "rex", "top", "rare", "bin",
        "bucket", "fillnull", "spath", "transaction", "regex", "reverse", "uniq", "makemv",
        "mvexpand", "addtotals", "iplocation",
    }
)  # fmt: skip
_SPL_TIME = re.compile(r"\b(earliest|latest|index|_index_earliest|_index_latest)\s*=", re.I)


def _outside_quotes(q: str) -> str:
    return _QUOTED.sub("''", q)


def _spl_outside_quotes(q: str) -> str:
    """``q`` with every double-quoted span collapsed to ``""``.

    SPL: only double quotes protect a pipe. Single quotes are field names inside eval/where and
    do NOT stop Splunk from splitting the pipeline, so they must not hide commands from the
    check. A backslash escapes the next character inside a quoted span. Outside one, whether
    ``\\"`` opens a span or is a literal quote is exactly where a checker and Splunk could
    disagree on the pipeline boundaries, so any backslash outside quotes is refused, and so
    is an unterminated quote.
    """
    out: list[str] = []
    i, n = 0, len(q)
    while i < n:
        c = q[i]
        if c == "\\":
            raise ConnectorError(
                "backslashes are only allowed inside double-quoted strings in SPL hunts"
            )
        if c == '"':
            j = i + 1
            while j < n and q[j] != '"':
                j += 2 if q[j] == "\\" else 1
            if j >= n:
                raise ConnectorError("unbalanced double quote in the SPL query")
            out.append('""')
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def spl(query: str) -> str:
    """Validated user part of an SPL search: '<search terms> | <allowed command> ...'."""
    q = query.strip()
    if not q:
        raise ConnectorError("the query is empty")
    bare = _spl_outside_quotes(q)
    if bare.startswith("|"):
        raise ConnectorError(
            "start with search terms; generating commands (| rest, | inputlookup …) are not allowed"
        )
    if "[" in bare or "`" in bare:
        raise ConnectorError("subsearches [ ] and macros ` ` are not allowed")
    if _SPL_TIME.search(bare):
        raise ConnectorError(
            "index and time range are set by VEXORA; remove index=/earliest=/latest="
        )
    for seg in bare.split("|")[1:]:
        cmd = (seg.strip().split(None, 1) or [""])[0].lower()
        if cmd not in SPL_COMMANDS:
            raise ConnectorError(
                f"command '{cmd or '(empty)'}' is not allowed; allowed: "
                + ", ".join(sorted(SPL_COMMANDS))
            )
    return q


_AQL_SELECT = re.compile(r"^\s*select\b", re.I)
_AQL_FROM = re.compile(r"\bfrom\s+(\w+)", re.I)
_AQL_RESERVED = re.compile(r"\b(last|start|stop|limit|parameters)\b", re.I)


def aql(query: str, *, limit: int, minutes: int) -> str:
    """A single SELECT over events/flows, with VEXORA's LIMIT and LAST n MINUTES appended."""
    q = query.strip().rstrip(";").strip()
    # Whether Ariel treats a backslash inside a quoted string as an escape decides where the
    # string ends; a checker that guesses wrong could miss a LAST/LIMIT clause. Fail closed:
    # no backslash at all (match Windows paths with LIKE and '%' instead).
    if "\\" in q:
        raise ConnectorError(
            "backslashes are not allowed in AQL hunts; use LIKE with '%' for paths"
        )
    bare = _outside_quotes(q)
    if not _AQL_SELECT.match(bare):
        raise ConnectorError("AQL queries must start with SELECT")
    if ";" in bare:
        raise ConnectorError("only one statement is allowed")
    tables = {t.lower() for t in _AQL_FROM.findall(bare)}
    if not tables or not tables <= {"events", "flows"}:
        raise ConnectorError("query FROM events or FROM flows")
    if _AQL_RESERVED.search(bare):
        raise ConnectorError("LIMIT and the time window (LAST/START/STOP) are set by VEXORA")
    return f"{q} LIMIT {int(limit)} LAST {int(minutes)} MINUTES"
