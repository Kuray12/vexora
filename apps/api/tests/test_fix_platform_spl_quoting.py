"""NV04: a backslash-escaped quote outside quotes must not hide pipes from the SPL guards."""

from __future__ import annotations

import pytest

from vexora.integrations.connectors.base import ConnectorError
from vexora.threat_intelligence.detection.sigma import spl_is_plain_search
from vexora.threat_intelligence.hunting import guard

BYPASSES = [
    'foo \\" | outputlookup vx_audit_dummy.csv | eval a="b"',
    'foo \\" | sendemail to=a@example.com | eval a="b"',
    'foo \\" [| makeresults] "',
    'foo \\" index=_audit "',
    # the reverse reading: \" as a literal quote, then a real quote hides the second pipe
    'a \\" | head 1 " | outputlookup x "',
    'foo "unterminated | outputlookup x.csv',
    "foo \\| outputlookup x.csv",
]


@pytest.mark.parametrize("q", BYPASSES)
def test_guard_refuses_backslash_outside_quotes_and_unbalanced_quotes(q: str) -> None:
    with pytest.raises(ConnectorError):
        guard.spl(q)


@pytest.mark.parametrize("q", BYPASSES)
def test_sigma_plain_search_refuses_the_same(q: str) -> None:
    assert not spl_is_plain_search(q)


@pytest.mark.parametrize(
    "q",
    [
        'Image="C:\\\\Windows\\\\System32\\\\cmd.exe" | stats count by host',
        'msg="say \\"hi | there\\"" | table _time msg',  # escaped quote inside quotes
        'error | rex field=_raw "(?<user>\\w+)" | table user',
        'sourcetype=linux_secure "Failed password" | stats count by src_ip',
    ],
)
def test_backslashes_inside_quotes_still_work(q: str) -> None:
    assert guard.spl(q) == q


def test_sigma_compiled_style_strings_still_plain() -> None:
    assert spl_is_plain_search('Image="*\\\\whoami.exe" CommandLine="*|*"')
    assert spl_is_plain_search('CommandLine="*\\"quoted\\"*" User="x"')
    assert not spl_is_plain_search('Image="*\\\\whoami.exe" | outputlookup y')
