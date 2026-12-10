"""Minimal Sigma -> IBM QRadar AQL WHERE-clause backend (VEXORA-maintained).

The community QRadar backend is not compatible with the pySigma version in use, so
this one supports what can be mapped reliably:

* keyword rules -> `UTF8(payload) ILIKE '%...%'`;
* Windows rules whose every field has a QRadar property in WINDOWS_FIELDS
  (Microsoft Windows Security Event Log DSM properties; several are custom event
  properties that must exist and be enabled in your QRadar).

String matching uses ILIKE (case-insensitive, like Sigma). Times are filtered on
`starttime` (epoch ms) by the caller, so no console timezone is involved.

Every field comparison is written two-valued, `("f" IS NOT NULL AND "f" ILIKE 'x')`.
In SQL a comparison on a missing property is NULL and `NOT NULL` is NULL, so a plain
`NOT "f" ILIKE 'x'` would *exclude* events without the property; Sigma treats them as
not matching the filter, i.e. `not filter` is true. `FALSE AND NULL` is FALSE, which
restores Sigma's semantics for negated filters.
"""

from __future__ import annotations

import re
from typing import Any, ClassVar

from sigma.conversion.base import TextQueryBackend
from sigma.conversion.deferred import DeferredQueryExpression
from sigma.conversion.state import ConversionState
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation
from sigma.rule import SigmaRule
from sigma.types import SigmaCompareExpression, SigmaString, SpecialChars

WINDOWS_FIELDS: dict[str, str] = {
    "EventID": "Event ID",
    "Image": "Process Path",
    "NewProcessName": "Process Path",
    "CommandLine": "Process CommandLine",
    "ProcessCommandLine": "Process CommandLine",
    "ParentImage": "Parent Process Path",
    "ParentProcessName": "Parent Process Path",
    "ProcessName": "Process Name",
    "OriginalFileName": "Original File Name",
    "TargetFilename": "Filename",
    "ServiceName": "Service Name",
    "ServiceFileName": "Service File Name",
    "ImagePath": "Service File Name",
    "LogonType": "Logon Type",
    "User": "username",
    "SubjectUserName": "username",
    "TargetUserName": "username",
    "IpAddress": "sourceip",
    "SourceIp": "sourceip",
    "DestinationIp": "destinationip",
    "SourcePort": "sourceport",
    "DestinationPort": "destinationport",
}


class AQLBackend(TextQueryBackend):
    name: ClassVar[str] = "VEXORA QRadar AQL"
    formats: ClassVar[dict[str, str]] = {"default": "AQL WHERE clause"}
    requires_pipeline: ClassVar[bool] = False

    group_expression = "({expr})"
    token_separator = " "  # noqa: S105 (query grammar, not a secret)
    or_token = "OR"  # noqa: S105 (query grammar, not a secret)
    and_token = "AND"  # noqa: S105 (query grammar, not a secret)
    not_token = "NOT"  # noqa: S105 (query grammar, not a secret)
    eq_token = " = "  # numbers; strings use eq_expression (ILIKE)  # noqa: S105 (query grammar, not a secret)
    field_quote = '"'
    # normalized fields (username, sourceip) stay bare; custom properties are quoted
    field_quote_pattern = re.compile(r"^[a-z_]+$")
    field_quote_pattern_negation = True
    str_quote = "'"
    escape_char = "'"
    add_escaped = "'"
    filter_chars = ""
    wildcard_multi = "%"
    wildcard_single = "_"
    eq_expression = "({field} IS NOT NULL AND {field} ILIKE {value})"
    re_expression = "({field} IS NOT NULL AND {field} IMATCHES '{regex}')"
    re_escape_char = "'"
    re_escape = ("'",)
    re_escape_escape_char = False
    cidr_expression = "({field} IS NOT NULL AND INCIDR('{value}', {field}))"
    compare_op_expression = "({field} IS NOT NULL AND {field} {operator} {value})"
    compare_operators: ClassVar[dict[Any, str]] = {
        SigmaCompareExpression.CompareOperators.LT: "<",
        SigmaCompareExpression.CompareOperators.LTE: "<=",
        SigmaCompareExpression.CompareOperators.GT: ">",
        SigmaCompareExpression.CompareOperators.GTE: ">=",
    }
    field_null_expression = "{field} IS NULL"
    unbound_value_str_expression = "UTF8(payload) ILIKE {value}"
    unbound_value_num_expression = "UTF8(payload) ILIKE '%{value}%'"

    def convert_condition_field_eq_val_num(
        self, cond: Any, state: ConversionState
    ) -> str | DeferredQueryExpression:
        f = self.escape_and_quote_field(cond.field)
        return f"({f} IS NOT NULL AND {f} = {cond.value})"

    def convert_condition_val_str(
        self, cond: Any, state: ConversionState
    ) -> str | DeferredQueryExpression:
        # Sigma keywords mean "the event contains this string"
        v: SigmaString = cond.value
        parts: list[Any] = list(v.s)
        if not parts or parts[0] != SpecialChars.WILDCARD_MULTI:
            parts.insert(0, SpecialChars.WILDCARD_MULTI)
        if parts[-1] != SpecialChars.WILDCARD_MULTI:
            parts.append(SpecialChars.WILDCARD_MULTI)
        cond.value = SigmaString.from_str("")
        cond.value.s = tuple(parts)
        return super().convert_condition_val_str(cond, state)


def qradar_pipeline() -> ProcessingPipeline:
    return ProcessingPipeline(
        name="vexora-qradar-windows",
        priority=20,
        items=[
            ProcessingItem(
                identifier="qradar_windows_fields",
                transformation=FieldMappingTransformation(WINDOWS_FIELDS),
                rule_conditions=[LogsourceCondition(product="windows")],
            )
        ],
    )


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


def unmapped_fields(rule: SigmaRule) -> list[str]:
    return sorted(f for f in rule_fields(rule) if f not in WINDOWS_FIELDS)
