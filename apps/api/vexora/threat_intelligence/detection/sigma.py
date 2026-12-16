"""Sigma rule validation and conversion (pySigma, LGPL).

Validation uses the reference parser; conversion to a Lucene query is used only
for read-only backtests against the connected SIEM. Nothing is deployed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import yaml
from sigma.backends.elasticsearch import LuceneBackend
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldFunctionTransformation
from sigma.rule import SigmaRule

MAX_BYTES = 64_000
TECH_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.I)
TACTICS = {
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
}
LEVELS = ("informational", "low", "medium", "high", "critical")


@dataclass
class Validation:
    ok: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "errors": self.errors, "warnings": self.warnings}


def _err(exc: Exception) -> str:
    return f"{type(exc).__name__.removeprefix('Sigma')}: {str(exc)[:300]}"


def attack_from_tags(tags: list[str]) -> tuple[list[str], list[str]]:
    techniques, tactics = [], []
    for t in tags:
        m = TECH_TAG.match(t)
        if m:
            techniques.append(m.group(1).upper())
        elif t.lower().startswith("attack."):
            name = t[7:].lower().replace("_", "-")
            if name in TACTICS:
                tactics.append(name)
    return sorted(set(techniques)), sorted(set(tactics))


def validate(content: str) -> Validation:
    if len(content.encode()) > MAX_BYTES:
        return Validation(False, [f"rule is larger than {MAX_BYTES // 1000} KB"])
    try:
        doc = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        return Validation(False, [f"YAML: {str(exc)[:300]}"])
    if not isinstance(doc, dict):
        return Validation(False, ["a Sigma rule must be a YAML mapping (one rule per document)"])
    try:
        rule = SigmaRule.from_yaml(content, collect_errors=True)
    except Exception as exc:  # pySigma raises many exception types on malformed input
        return Validation(False, [_err(exc)])
    errors = [_err(e) for e in rule.errors]
    if not errors:
        try:  # resolves the condition against the detection items
            LuceneBackend().convert_rule(rule)
        except Exception as exc:
            errors.append(_err(exc))
    tags = [str(t) for t in rule.tags or []]
    techniques, tactics = attack_from_tags(tags)
    warnings = []
    if not doc.get("id"):
        warnings.append("no 'id' (a UUID keeps the rule identifiable across versions)")
    if not rule.description:
        warnings.append("no 'description'")
    if not doc.get("level"):
        warnings.append("no 'level'")
    if not techniques:
        warnings.append("no ATT&CK technique tag (attack.tNNNN): not counted in coverage")
    if not doc.get("falsepositives"):
        warnings.append("no 'falsepositives' listed")
    ls = rule.logsource
    meta = {
        "title": str(rule.title or doc.get("title") or "")[:300],
        "uid": str(rule.id) if rule.id else None,
        "level": str(rule.level.name).lower() if rule.level else None,
        "sigma_status": str(rule.status.name).lower() if rule.status else None,
        "logsource": {
            k: v
            for k, v in {
                "product": ls.product,
                "category": ls.category,
                "service": ls.service,
            }.items()
            if v
        }
        if ls
        else {},
        "tags": tags,
        "techniques": techniques,
        "tactics": tactics,
        "description": (rule.description or "")[:2000] or None,
    }
    return Validation(not errors, errors, warnings, meta)


def _lower_first(f: str | None) -> str:
    return (f or "")[:1].lower() + (f or "")[1:]


def wazuh_pipeline() -> ProcessingPipeline:
    """Sigma field names -> Wazuh decoder fields (Windows event channel, Linux auditd)."""
    return ProcessingPipeline(
        name="vexora-wazuh",
        priority=20,
        items=[
            ProcessingItem(
                identifier="wazuh_windows",
                transformation=FieldFunctionTransformation(
                    mapping={
                        "EventID": "data.win.system.eventID",
                        "Provider_Name": "data.win.system.providerName",
                        "Channel": "data.win.system.channel",
                        "Computer": "data.win.system.computer",
                    },
                    transform_func=lambda f: "data.win.eventdata." + _lower_first(f),
                ),
                rule_conditions=[LogsourceCondition(product="windows")],
            ),
            ProcessingItem(
                identifier="wazuh_auditd",
                transformation=FieldFunctionTransformation(
                    mapping={}, transform_func=lambda f: "data.audit." + (f or "").lower()
                ),
                rule_conditions=[LogsourceCondition(product="linux", service="auditd")],
            ),
        ],
    )


def convert(content: str, vendor: str) -> tuple[str, list[str]]:
    """Lucene query for a backtest on ``vendor`` (wazuh | elastic), plus mapping caveats."""
    content = normalize(content)
    rule = SigmaRule.from_yaml(content)
    notes: list[str] = []
    need = data_need(rule)
    if need in EXTRA_NEEDS:
        q, reason, _ = _compile(vendor, content, need)
        if q is None:
            raise ValueError(reason or "no field mapping for this log source")
        return q, [*EXTRA_NOTES.get((vendor, need), []), LOGSOURCE_NOTE]
    ls = rule.logsource
    product, service = (ls.product if ls else None), (ls.service if ls else None)
    if vendor == "wazuh":
        pipeline = wazuh_pipeline()
        if product != "windows" and not (product == "linux" and service == "auditd"):
            notes.append(
                "No Wazuh field mapping for this log source: Sigma field names are used as-is "
                "and may not exist in the index. Adjust the query in Threat Hunting if needed."
            )
    else:
        from sigma.pipelines.elasticsearch.windows import ecs_windows

        pipeline = ecs_windows() if product == "windows" else ProcessingPipeline()
        if product != "windows":
            notes.append(
                "No ECS mapping bundled for this log source: Sigma field names are used as-is."
            )
    notes.append(LOGSOURCE_NOTE)
    queries = LuceneBackend(pipeline).convert_rule(rule)
    query = " OR ".join(f"({q})" for q in queries) if len(queries) > 1 else queries[0]
    return str(query), notes


# ----------------------------------------------------------------------------- runnability

SYSMON_CATEGORIES = {
    "process_creation",
    "network_connection",
    "file_event",
    "file_delete",
    "file_change",
    "file_access",
    "file_rename",
    "file_executable_detected",
    "registry_event",
    "registry_add",
    "registry_set",
    "registry_delete",
    "registry_rename",
    "image_load",
    "dns_query",
    "pipe_created",
    "create_remote_thread",
    "create_stream_hash",
    "process_access",
    "process_tampering",
    "driver_load",
    "raw_access_thread",
    "wmi_event",
    "sysmon_status",
    "sysmon_error",
    "clipboard_capture",
}
DATA_NEEDS = {
    "windows_sysmon": "Windows Sysmon events",
    "windows": "Windows event logs",
    "linux_auditd": "Linux auditd events",
    "any": "any events (keyword rule)",
    "web": "web server / proxy access logs",
    "linux": "Linux process and file events (ECS)",
    "cloudtrail": "AWS CloudTrail events",
}
LOGSOURCE_NOTE = (
    "Log source conditions (e.g. Sysmon event type) are not added: the query matches any "
    "event that has these field values."
)
# Generic categories (no product) are Sysmon event types: run them as Windows Sysmon rules.
GENERIC_AS_SYSMON = {"process_creation", "file_event", "dns_query", "network_connection"}


def normalize(content: str) -> str:
    """A rule with a generic Sysmon-type log source (no product) is compiled as Windows.

    Only the compiled copy changes; the stored rule keeps its own log source.
    """
    try:
        doc = yaml.safe_load(content)
    except yaml.YAMLError:
        return content
    ls = doc.get("logsource") if isinstance(doc, dict) else None
    if (
        isinstance(ls, dict)
        and not ls.get("product")
        and not ls.get("service")
        and ls.get("category") in GENERIC_AS_SYSMON
    ):
        doc["logsource"] = {**ls, "product": "windows"}
        return str(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True))
    return content


# --------------------------------------------------------------------- extra field mappings
# Needs beyond Windows/auditd: which SIEM field each Sigma field becomes. A rule that uses a
# field missing here is not run (an unmapped field would silently never match).
WEB_CATEGORIES = {"webserver", "proxy"}
EXTRA_NEEDS = {"web", "linux", "cloudtrail"}
EXTRA_VENDORS = {
    "web": {"wazuh", "elastic", "sentinel"},
    "linux": {"elastic", "sentinel"},
    "cloudtrail": {"wazuh", "elastic", "sentinel"},
}
WAZUH_RAW = "full_log"
FIELD_MAPS: dict[tuple[str, str], dict[str, str]] = {
    # Wazuh web-accesslog / squid decoders: srcip, protocol (HTTP method), url, id (status).
    # Headers are not decoded: they are matched as phrases in the raw log line.
    ("wazuh", "web"): {
        "c-ip": "data.srcip",
        "cs-method": "data.protocol",
        "cs-uri-stem": "data.url",
        "cs-uri-query": "data.url",
        "cs-uri": "data.url",
        "c-uri": "data.url",
        "c-uri-stem": "data.url",
        "c-uri-query": "data.url",
        "sc-status": "data.id",
        "cs-user-agent": WAZUH_RAW,
        "c-useragent": WAZUH_RAW,
        "cs-referer": WAZUH_RAW,
        "cs-host": WAZUH_RAW,
        "r-dns": WAZUH_RAW,
    },
    ("elastic", "web"): {
        "c-ip": "source.ip",
        "cs-method": "http.request.method",
        "cs-uri-stem": "url.path",
        "cs-uri-query": "url.query",
        "cs-uri": "url.original",
        "c-uri": "url.original",
        "c-uri-stem": "url.path",
        "c-uri-query": "url.query",
        "sc-status": "http.response.status_code",
        "cs-user-agent": "user_agent.original",
        "c-useragent": "user_agent.original",
        "cs-referer": "http.request.referrer",
        "cs-host": "url.domain",
        "r-dns": "url.domain",
    },
    ("elastic", "linux"): {
        "Image": "process.executable",
        "CommandLine": "process.command_line",
        "ParentImage": "process.parent.executable",
        "ParentCommandLine": "process.parent.command_line",
        "CurrentDirectory": "process.working_directory",
        "User": "user.name",
        "ProcessId": "process.pid",
        "ParentProcessId": "process.parent.pid",
        "TargetFilename": "file.path",
    },
    ("elastic", "cloudtrail"): {
        "eventName": "event.action",
        "eventSource": "event.provider",
        "errorCode": "aws.cloudtrail.error_code",
        "errorMessage": "aws.cloudtrail.error_message",
        "userAgent": "user_agent.original",
        "sourceIPAddress": "source.address",
        "awsRegion": "cloud.region",
        "eventType": "aws.cloudtrail.event_type",
        "userIdentity.arn": "aws.cloudtrail.user_identity.arn",
        "userIdentity.type": "aws.cloudtrail.user_identity.type",
        "userIdentity.accessKeyId": "aws.cloudtrail.user_identity.access_key_id",
    },
}
FIELD_PREFIXES: dict[tuple[str, str], dict[str, str]] = {
    ("wazuh", "cloudtrail"): {"": "data.aws."},  # Wazuh aws-s3 module keeps CloudTrail names
    ("elastic", "cloudtrail"): {
        "requestParameters.": "aws.cloudtrail.flattened.request_parameters.",
        "responseElements.": "aws.cloudtrail.flattened.response_elements.",
    },
}
EXTRA_NOTES: dict[tuple[str, str], list[str]] = {
    ("wazuh", "web"): [
        "Web/proxy fields map to the Wazuh access log decoder (data.url, data.srcip, "
        "data.protocol, data.id); user agent, referer and host are matched as phrases in "
        "full_log. Wazuh stores these events only with the archives index enabled.",
    ],
    ("wazuh", "cloudtrail"): ["CloudTrail fields map to the Wazuh AWS module (data.aws.*)."],
}
WAZUH_LINUX_REASON = (
    "Wazuh's auditd decoder splits the command line into separate arguments (a0, a1, ...), so "
    "this Sysmon-for-Linux style rule cannot match reliably; it runs on Elastic, or copy it "
    "and adapt it to auditd fields"
)


def map_field(vendor: str, need: str, f: str) -> str | None:
    m = FIELD_MAPS.get((vendor, need), {})
    if f in m:
        return m[f]
    for pre, to in FIELD_PREFIXES.get((vendor, need), {}).items():
        if f.startswith(pre):
            return to + f[len(pre) :]
    return None


def rule_fields(rule: SigmaRule) -> set[str]:
    out: set[str] = set()

    def walk(d: Any) -> None:
        items = getattr(d, "detection_items", None)
        if items is None:
            if getattr(d, "field", None):
                out.add(d.field)
            return
        for i in items:
            walk(i)

    for d in rule.detection.detections.values() if rule.detection else []:
        walk(d)
    return out


def _extra_backend(vendor: str, need: str) -> LuceneBackend:
    key = f"{vendor}:{need}"
    if key not in _BACKENDS:
        pipeline = ProcessingPipeline(
            name=f"vexora-{vendor}-{need}",
            priority=20,
            items=[
                ProcessingItem(
                    identifier=f"{vendor}_{need}",
                    transformation=FieldFunctionTransformation(
                        mapping={},
                        transform_func=lambda f, v=vendor, n=need: map_field(v, n, f or "") or f,
                    ),
                )
            ],
        )
        _BACKENDS[key] = LuceneBackend(pipeline)
    return _BACKENDS[key]


# one value: optional leading/trailing wildcard, no inner wildcard
_RAW_VALUE = r"\*?((?:[^*?\s\\()\"]|\\.)+)\*?"
_RAW_TERM = re.compile(r"\b" + WAZUH_RAW + ":" + _RAW_VALUE + r"(?![\w*])")
_RAW_GROUP = re.compile(r"\b" + WAZUH_RAW + r":\(([^()\"]*)\)")
_RAW_ONE = re.compile("^" + _RAW_VALUE + "$")


def _phrase(value: str) -> str:
    raw = _UNESCAPE.sub(r"\1", value)
    return '"' + raw.replace("\\", "\\\\").replace('"', '\\"') + '"'


def raw_phrases(query: str) -> str:
    r"""`full_log:*foo\ bar*` -> `full_log:"foo bar"`, also inside `full_log:(a OR b)`.

    full_log is analysed text, where a wildcard never spans words; a phrase matches the
    words anywhere in the log line (contains / starts with / ends with all become "contains").
    A value with an inner wildcard is left as it is.
    """

    def group(m: re.Match[str]) -> str:
        parts = re.split(r"( OR | AND )", m.group(1))
        out = []
        for p in parts:
            one = _RAW_ONE.match(p)
            out.append(_phrase(one.group(1)) if one and p not in (" OR ", " AND ") else p)
        return WAZUH_RAW + ":(" + "".join(out) + ")"

    query = _RAW_GROUP.sub(group, query)
    return _RAW_TERM.sub(lambda m: WAZUH_RAW + ":" + _phrase(m.group(1)), query)


def _keyword_only(rule: SigmaRule) -> bool:
    def walk(d: Any) -> bool:
        items = getattr(d, "detection_items", None)
        if items is None:  # a single detection item
            return getattr(d, "field", "x") is None
        return all(walk(i) for i in items)

    dets = rule.detection.detections.values() if rule.detection else []
    return bool(dets) and all(walk(d) for d in dets)


def data_need(rule: SigmaRule) -> str | None:
    ls = rule.logsource
    product, service, category = ls.product, ls.service, ls.category
    if _keyword_only(rule):
        return "any"
    if category in WEB_CATEGORIES:
        return "web"
    if product == "aws" and service == "cloudtrail":
        return "cloudtrail"
    if product == "linux" and category in ("process_creation", "file_event") and not service:
        return "linux"
    if product == "windows":
        return "windows_sysmon" if category in SYSMON_CATEGORIES and not service else "windows"
    if product == "linux" and service == "auditd":
        return "linux_auditd"
    return None


_BACKENDS: dict[str, LuceneBackend] = {}


def _backend(vendor: str) -> LuceneBackend:
    if vendor not in _BACKENDS:
        if vendor == "wazuh":
            _BACKENDS[vendor] = LuceneBackend(wazuh_pipeline())
        else:
            from sigma.pipelines.elasticsearch.windows import ecs_windows

            _BACKENDS[vendor] = LuceneBackend(ecs_windows())
    return _BACKENDS[vendor]


VENDORS = ("wazuh", "elastic", "splunk", "qradar", "sentinel")
COMPILER_VERSION = 5  # bump when compiled queries change; triggers a library re-import
RAW_LOG_FIELD = {"wazuh": "full_log", "elastic": "message"}  # Lucene keyword rules
# an unfielded "contains" term: *...* with escaped characters and no inner wildcard
_KW_TERM = re.compile(r"(?<![\w\\:])\*((?:[^*?\s\\()]|\\.)+)\*(?![\w*])")
_UNESCAPE = re.compile(r"\\(.)")


def keyword_phrases(query: str) -> str:
    r"""`*foo\ bar*` (contains) -> `"foo bar"` (phrase on the analysed raw log field).

    A leading-wildcard term over every field is very expensive for the indexer and does
    not match analysed text containing spaces; a phrase query is cheap and correct for
    "the log line contains these words".
    """

    def repl(m: re.Match[str]) -> str:
        raw = _UNESCAPE.sub(r"\1", m.group(1))
        return '"' + raw.replace("\\", "\\\\").replace('"', '\\"') + '"'

    return _KW_TERM.sub(repl, query)


def _join(queries: list[Any]) -> str:
    return " OR ".join(f"({x})" for x in queries) if len(queries) > 1 else str(queries[0])


def _spl_bare(q: str) -> str | None:
    """``q`` without its double-quoted spans; None when the quoting is ambiguous.

    Single quotes do not protect a pipe in SPL. A backslash outside a quoted span (``\\"``:
    literal quote or start of a span?) or an unterminated quote could make this check and
    Splunk see different pipeline boundaries, so such strings are not plain searches.
    """
    out: list[str] = []
    i, n = 0, len(q)
    while i < n:
        c = q[i]
        if c == "\\":
            return None
        if c == '"':
            j = i + 1
            while j < n and q[j] != '"':
                j += 2 if q[j] == "\\" else 1
            if j >= n:
                return None
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def spl_is_plain_search(q: str) -> bool:
    """True when an SPL string is only search terms: no pipe, subsearch or macro.

    Pipes can run commands that write or send data (outputlookup, sendemail, collect...).
    VEXORA only appends its own `| head`, so generated rules must not contain any.
    """
    bare = _spl_bare(q)
    return bare is not None and not any(ch in bare for ch in "|[]`")


_KQL_TABLE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)")


def _compile(vendor: str, content: str, need: str) -> tuple[str | None, str | None, str]:
    """(query, reason-if-unsupported, data-need key) for one vendor."""
    rule = SigmaRule.from_yaml(content)
    if need in EXTRA_NEEDS and vendor not in EXTRA_VENDORS[need]:
        if vendor == "wazuh" and need == "linux":
            return None, WAZUH_LINUX_REASON, need
        return None, f"no {vendor} field mapping for {DATA_NEEDS[need]}", need
    if need in EXTRA_NEEDS and vendor in ("wazuh", "elastic"):
        missing = sorted(f for f in rule_fields(rule) if map_field(vendor, need, f) is None)
        if missing:
            return None, f"no {vendor} field mapping for {', '.join(missing[:4])}", need
        q = _join(_extra_backend(vendor, need).convert_rule(rule))
        return (raw_phrases(q) if vendor == "wazuh" else q), None, need
    if vendor in ("wazuh", "elastic"):
        if vendor == "elastic" and need == "linux_auditd":
            return None, "no auditd field mapping on Elastic", need
        q = _join(_backend(vendor).convert_rule(rule))
        return (keyword_phrases(q) if need == "any" else q), None, need
    if vendor == "splunk":
        from sigma.backends.splunk import SplunkBackend
        from sigma.pipelines.splunk import splunk_windows_pipeline

        q = _join(SplunkBackend(splunk_windows_pipeline()).convert_rule(rule))
        if not spl_is_plain_search(q):
            return None, "needs SPL pipes, subsearches or macros (not run, for safety)", need
        return q, None, need
    if vendor == "qradar":
        from vexora.threat_intelligence.detection import aql

        if need == "linux_auditd":
            return None, "no auditd property mapping on QRadar", need
        if need != "any":
            missing = aql.unmapped_fields(rule)
            if missing:
                return None, f"no QRadar property mapping for {', '.join(missing[:4])}", need
        q = _join(aql.AQLBackend(aql.qradar_pipeline()).convert_rule(SigmaRule.from_yaml(content)))
        return q, None, ("any" if need == "any" else "windows")
    if vendor == "sentinel":
        from sigma.backends.kusto import KustoBackend
        from sigma.pipelines.azuremonitor import azure_monitor_pipeline
        from sigma.pipelines.sentinelasim import sentinel_asim_pipeline

        if need == "any":
            return None, "keyword rules have no table to search on Sentinel", need
        last: Exception | None = None
        pipelines: list[Any] = [sentinel_asim_pipeline, azure_monitor_pipeline]
        svc = rule.logsource.service
        if rule.logsource.product == "windows" and svc:
            # Windows event channels: Security -> SecurityEvent, others -> Event (AMA tables)
            table = "SecurityEvent" if svc == "security" else "Event"
            pipelines.append(lambda: azure_monitor_pipeline(query_table=table))
        for pipeline in pipelines:
            try:
                q = _join(KustoBackend(pipeline()).convert_rule(SigmaRule.from_yaml(content)))
            except Exception as exc:
                last = exc
                continue
            m = _KQL_TABLE.match(q)
            if not m:
                return None, "could not determine the KQL table", need
            return q, None, m.group(1)  # data need = the table (or ASIM parser)
        return None, f"no Sentinel table/field mapping ({_err(last) if last else 'unknown'})", need
    raise ValueError(vendor)


def analyze(content: str) -> tuple[dict[str, Any], dict[str, str]]:
    """Per-vendor support ({"ok", "needs", "reason"}) and the compiled query.

    pySigma's processing pipelines rewrite the rule object in place, so every vendor
    conversion starts from a freshly parsed rule.
    """
    content = normalize(content)
    rule = SigmaRule.from_yaml(content)
    need = data_need(rule)
    ls = rule.logsource
    where = "/".join(x for x in (ls.product, ls.service or ls.category) if x) or "unspecified"
    support: dict[str, Any] = {}
    compiled: dict[str, str] = {}
    for vendor in VENDORS:
        if need is None:
            support[vendor] = {
                "ok": False,
                "needs": None,
                "reason": f"no field mapping for {where}",
            }
            continue
        try:
            q, reason, key = _compile(vendor, content, need)
        except Exception as exc:
            q, reason, key = None, f"conversion failed: {_err(exc)}", need
        if q is None:
            support[vendor] = {"ok": False, "needs": key, "reason": reason}
        else:
            compiled[vendor] = q
            support[vendor] = {"ok": True, "needs": key, "reason": None}
    return support, compiled
