"""Renderer-independent report document model.

Collectors build a ``ReportDoc`` from real data; the PDF template renders any
``ReportDoc``. Nothing in here is invented: empty data produces explicit
"no data" blocks rather than placeholder numbers.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

Tone = Literal["default", "critical", "high", "warning", "success", "info"]


@dataclass
class Kpi:
    label: str
    value: str
    note: str | None = None
    tone: Tone = "default"


@dataclass
class KpiRow:
    items: list[Kpi]


@dataclass
class Bars:
    title: str
    items: list[tuple[str, int]]
    tone: Tone = "default"
    note: str | None = None
    empty_text: str = "No data in this period."


@dataclass
class StackedSeries:
    """Per-bucket series (e.g. sign-ins per day: success vs failure)."""

    title: str
    buckets: list[str]
    series: list[tuple[str, Tone, list[int]]]
    note: str | None = None
    empty_text: str = "No data in this period."


@dataclass
class Table:
    title: str | None
    columns: list[str]
    rows: list[list[str]]
    widths: list[float] | None = None  # relative widths
    note: str | None = None
    empty_text: str = "No records in this period."
    mono_columns: tuple[int, ...] = ()


@dataclass
class Callout:
    title: str
    lines: list[str]
    tone: Tone = "info"


@dataclass
class Para:
    text: str


@dataclass
class Unavailable:
    """A report section whose source module/data does not exist (yet).

    Rendered as an explicit, visually distinct notice: never as zeros or
    placeholder figures.
    """

    reason: str
    how_to_enable: str | None
    prerequisites: list[str]
    planned_contents: list[str]
    kind: str = "not_available"  # not_available | insufficient_permission


Block = KpiRow | Bars | StackedSeries | Table | Callout | Para | Unavailable


@dataclass
class Section:
    title: str
    intro: str | None = None
    blocks: list[Block] = field(default_factory=list)


@dataclass
class CoverageItem:
    label: str
    included: bool
    note: str


@dataclass
class ReportDoc:
    type_label: str
    title: str
    subtitle: str
    organization: str
    period_label: str
    timezone: str
    generated_at_label: str
    generated_by: str
    report_id: str
    kpis: list[Kpi]
    highlights: list[str]
    coverage: list[CoverageItem]
    sections: list[Section]
    methodology: list[str]
