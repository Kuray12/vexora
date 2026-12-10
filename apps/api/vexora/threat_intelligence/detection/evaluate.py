"""Local evaluation of a Sigma rule against a sample event (rule fixtures).

Used for positive/negative fixtures: "this event must fire the rule" / "this near-miss
must not". Events use the rule's own field names (Sigma taxonomy), so fixtures are SIEM
independent. Semantics follow Sigma: string matching is case-insensitive with wildcards,
`|re` is case-sensitive, a missing field never equals a value (so `not filter` is true
when the filter's field is absent), keywords match anywhere in the event.
"""

from __future__ import annotations

import ipaddress
import json
import operator
import re
from typing import Any

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaBool,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
)

MAX_TESTS = 20
MAX_EVENT_BYTES = 20_000


class Unsupported(Exception):
    pass


def _lookup(event: dict[str, Any], field: str) -> Any:
    if field in event:
        return event[field]
    low = {k.lower(): v for k, v in event.items()}
    if field.lower() in low:
        return low[field.lower()]
    cur: Any = event  # dotted path, e.g. process.command_line
    for part in field.split("."):
        if not isinstance(cur, dict):
            return None
        nxt = {k.lower(): v for k, v in cur.items()}.get(part.lower())
        if nxt is None:
            return None
        cur = nxt
    return cur


_OPS = {
    SigmaCompareExpression.CompareOperators.LT: operator.lt,
    SigmaCompareExpression.CompareOperators.LTE: operator.le,
    SigmaCompareExpression.CompareOperators.GT: operator.gt,
    SigmaCompareExpression.CompareOperators.GTE: operator.ge,
}


def _num(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _match(val: Any, expected: Any) -> bool:
    if isinstance(expected, SigmaNull):
        return val is None
    if isinstance(expected, SigmaExists):
        return (val is not None) == bool(expected.exists)
    if val is None:
        return False
    if isinstance(val, list):
        return any(_match(v, expected) for v in val)
    if isinstance(expected, SigmaString):
        rx = str(expected.to_regex().regexp)
        return re.fullmatch(rx, str(val), re.IGNORECASE | re.DOTALL) is not None
    if isinstance(expected, SigmaNumber):
        n = _num(val)
        return n is not None and n == float(expected.number)
    if isinstance(expected, SigmaRegularExpression):
        flags = 0
        for f in getattr(expected, "flags", None) or []:
            flags |= {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}.get(
                str(getattr(f, "value", f))[:1].lower(), 0
            )
        return re.search(str(expected.regexp), str(val), flags) is not None
    if isinstance(expected, SigmaCIDRExpression):
        try:
            return ipaddress.ip_address(str(val)) in expected.network
        except ValueError:
            return False
    if isinstance(expected, SigmaCompareExpression):
        n = _num(val)
        return n is not None and _OPS[expected.op](n, float(expected.number.number))
    if isinstance(expected, SigmaBool):
        return str(val).lower() == str(expected.boolean).lower()
    raise Unsupported(f"value type {type(expected).__name__} is not supported in fixtures")


def _strings(event: Any) -> list[str]:
    if isinstance(event, dict):
        return [s for v in event.values() for s in _strings(v)]
    if isinstance(event, list):
        return [s for v in event for s in _strings(v)]
    return [] if event is None else [str(event)]


def _eval(node: Any, event: dict[str, Any]) -> bool:
    if isinstance(node, ConditionOR):
        return any(_eval(a, event) for a in node.args)
    if isinstance(node, ConditionAND):
        return all(_eval(a, event) for a in node.args)
    if isinstance(node, ConditionNOT):
        return not _eval(node.args[0], event)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return _match(_lookup(event, node.field), node.value)
    if isinstance(node, ConditionValueExpression):  # keyword: anywhere in the event
        v = node.value
        if isinstance(v, SigmaString) and not v.contains_special():
            needle = str(v).lower()
            return any(needle in s.lower() for s in _strings(event))
        return any(_match(s, v) for s in _strings(event))
    raise Unsupported(f"condition {type(node).__name__} is not supported in fixtures")


def matches(content: str, event: dict[str, Any]) -> bool:
    rule = SigmaRule.from_yaml(content)
    return any(_eval(c.parsed, event) for c in rule.detection.parsed_condition)


def run_tests(content: str, tests: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for t in tests:
        expect = t.get("expect") == "match"
        try:
            actual: bool | None = matches(content, t.get("event") or {})
            err = None
        except Exception as exc:  # invalid rule or unsupported construct
            actual, err = None, f"{type(exc).__name__}: {str(exc)[:200]}"
        out.append(
            {
                "name": t.get("name"),
                "expect": "match" if expect else "no_match",
                "actual": None if actual is None else ("match" if actual else "no_match"),
                "passed": actual is not None and actual == expect,
                "error": err,
            }
        )
    return out


def validate_tests(tests: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if len(tests) > MAX_TESTS:
        raise ValueError(f"at most {MAX_TESTS} fixtures per rule")
    clean = []
    for i, t in enumerate(tests):
        if t.get("expect") not in ("match", "no_match"):
            raise ValueError(f"fixture {i + 1}: expect must be 'match' or 'no_match'")
        if not isinstance(t.get("event"), dict) or not t["event"]:
            raise ValueError(f"fixture {i + 1}: event must be a non-empty JSON object")
        if len(json.dumps(t["event"])) > MAX_EVENT_BYTES:
            raise ValueError(f"fixture {i + 1}: event larger than {MAX_EVENT_BYTES // 1000} KB")
        clean.append(
            {
                "name": str(t.get("name") or f"Fixture {i + 1}")[:120],
                "expect": t["expect"],
                "event": t["event"],
            }
        )
    return clean
