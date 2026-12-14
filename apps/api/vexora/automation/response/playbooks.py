"""Declarative, vendor-neutral playbooks.

A playbook says *what* to do ("block the public IPs of this alert", "contain the host");
every enabled connector that supports the capability is used, whatever its vendor. A
playbook only gathers evidence automatically: every response action it proposes is a
request that waits for four-eyes approval and explicit execution.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
import uuid
from datetime import timedelta
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)
from sqlalchemy import and_, exists, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor
from vexora.api.errors import AppError, ValidationFailed
from vexora.automation.response import ir_procedures as irp
from vexora.automation.response import service as rsvc
from vexora.automation.response.capabilities import CAPABILITIES
from vexora.automation.response.models import Playbook, PlaybookRun
from vexora.core.audit import service as audit
from vexora.db.base import utcnow
from vexora.soc_operations.alerts.models import Alert

log = logging.getLogger(__name__)
SEVERITY_ORDER = ["informational", "low", "medium", "high", "critical"]
ENRICH_TOOLS = ("ti.lookup", "ti.ip_reputation", "entity.profile", "vulns.asset")
EntityType = Literal["ip", "host", "file_hash", "user", "domain", "url"]
MALICIOUS_SCORE = 75
AUTO_WINDOW = timedelta(hours=1)
MAX_AUTO_PER_CYCLE = 200
OVERLAP = timedelta(minutes=2)


class Trigger(BaseModel):
    model_config = ConfigDict(extra="forbid")
    categories: list[str] = Field(default_factory=list, max_length=10)
    signals_any: list[str] = Field(default_factory=list, max_length=10)
    min_severity: Literal["informational", "low", "medium", "high", "critical"] = "medium"
    ti_match: bool = False  # only when an alert entity matches threat intelligence
    # Extra condition (AND): one of these words/phrases appears in the alert title or rule
    # groups, matched case-insensitively on word boundaries.
    keywords_any: list[str] = Field(default_factory=list, max_length=30)

    @field_validator("keywords_any")
    @classmethod
    def _kw(cls, v: list[str]) -> list[str]:
        out = [k.strip().lower() for k in v if k.strip()]
        if any(len(k) > 60 for k in out):
            raise ValueError("keywords are at most 60 characters")
        return list(dict.fromkeys(out))


class Phase(BaseModel):
    """A human step group of the response procedure (shown to analysts, never executed)."""

    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=3, max_length=120)
    within: str | None = Field(default=None, max_length=40)  # target time, e.g. "15 minutes"
    steps: list[str] = Field(min_length=1, max_length=12)

    @field_validator("steps")
    @classmethod
    def _steps(cls, v: list[str]) -> list[str]:
        if any(not x.strip() or len(x) > 400 for x in v):
            raise ValueError("each step is 1 to 400 characters")
        return [x.strip() for x in v]


class Reference(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=3, max_length=160)
    url: str = Field(pattern=r"^https://[^\s]{4,300}$")


class Step(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-z0-9_]{1,40}$")
    title: str = Field(min_length=3, max_length=120)
    kind: Literal["enrich", "action"]
    for_each: EntityType
    tool: str | None = None
    capability: str | None = None
    only_public: bool = False
    only_malicious: bool = False
    params: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check(self) -> Step:
        if self.kind == "enrich" and self.tool not in ENRICH_TOOLS:
            raise ValueError(f"enrich steps use one of {ENRICH_TOOLS}")
        if self.kind == "action":
            cap = CAPABILITIES.get(self.capability or "")
            if cap is None:
                raise ValueError(f"unknown capability '{self.capability}'")
            want = {"host": "host", "ip": "ip", "hash": "file_hash", "user": "user"}.get(
                cap.target_type
            )
            if want != self.for_each:
                raise ValueError(f"{cap.key} acts on '{want}' entities, not '{self.for_each}'")
        return self


class Definition(BaseModel):
    model_config = ConfigDict(extra="forbid")
    trigger: Trigger
    steps: list[Step] = Field(min_length=1, max_length=12)
    max_targets: int = Field(default=5, ge=1, le=20)
    guidance: str | None = Field(default=None, max_length=2000)
    procedure: list[Phase] = Field(default_factory=list, max_length=10)
    references: list[Reference] = Field(default_factory=list, max_length=6)
    attribution: str | None = Field(default=None, max_length=400)


def _sha(d: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(d, sort_keys=True).encode()).hexdigest()


def _enrich(id_: str, title: str, tool: str, on: str, **kw: Any) -> dict[str, Any]:
    return {"id": id_, "title": title, "kind": "enrich", "tool": tool, "for_each": on, **kw}


def _act(id_: str, title: str, cap: str, on: str, **kw: Any) -> dict[str, Any]:
    return {"id": id_, "title": title, "kind": "action", "capability": cap, "for_each": on, **kw}


IP_REP = _enrich("ip_rep", "IP reputation", "ti.ip_reputation", "ip", only_public=True)
IP_TI = _enrich("ip_ti", "Threat intelligence on IPs", "ti.lookup", "ip", only_public=True)
HOST = _enrich("host", "Host profile", "entity.profile", "host")
HASH_TI = _enrich("hash_ti", "Threat intelligence on file hashes", "ti.lookup", "file_hash")
CONTAIN = _act("contain", "Contain the host", "edr.contain_host", "host")
TRIAGE = _act("triage", "Collect forensic triage", "forensics.collect_triage", "host")
REVOKE = _act("revoke", "Revoke the user's sessions", "identity.revoke_sessions", "user")
URL_TI = _enrich("url_ti", "Threat intelligence on URLs", "ti.lookup", "url")
DOMAIN_TI = _enrich("domain_ti", "Threat intelligence on domains", "ti.lookup", "domain")
IR_REFS = [irp.NIST, irp.CISA_PLAYBOOKS, irp.SOCFORTRESS]

BUILTIN: list[dict[str, Any]] = [
    {
        "key": "vx-pb-bruteforce-block",
        "version": "1.0.0",
        "name": "Block brute-force source",
        "description": "Brute force or password spraying from a public address: gather its "
        "reputation and propose a 24-hour block on every connected firewall.",
        "definition": {
            "trigger": {"signals_any": ["brute_force", "password_spray"], "min_severity": "medium"},
            "steps": [
                IP_REP,
                IP_TI,
                _act(
                    "block_ip",
                    "Block the source IP for 24 h",
                    "network.block_ip",
                    "ip",
                    only_public=True,
                    params={"duration_minutes": 1440},
                ),
            ],
            "guidance": "Check that the address is not a partner, VPN egress or scanner you run.",
        },
    },
    {
        "key": "vx-pb-account-takeover",
        "version": "1.1.0",
        "name": "Possible account takeover",
        "description": "A successful login after failures: propose blocking the public source and "
        "containing the host the account logged into.",
        "definition": {
            "trigger": {"signals_any": ["successful_login_after_failures"], "min_severity": "high"},
            "steps": [
                IP_REP,
                IP_TI,
                HOST,
                _act(
                    "block_ip",
                    "Block the source IP for 7 days",
                    "network.block_ip",
                    "ip",
                    only_public=True,
                    params={"duration_minutes": 10080},
                ),
                CONTAIN,
                REVOKE,
            ],
            "guidance": "Confirm with the account owner; reset credentials and sessions.",
            "procedure": irp.ACCOUNT_COMPROMISE,
            "references": IR_REFS,
        },
    },
    {
        "key": "vx-pb-malware-contain",
        "version": "1.1.0",
        "name": "Malware on an endpoint",
        "description": "Malware detected: profile the host, check the file hash, propose host "
        "containment and a blocklist entry for the hash on every EDR.",
        "definition": {
            "trigger": {
                "categories": ["malware"],
                "signals_any": ["malware_detected", "hash_match"],
                "min_severity": "high",
            },
            "steps": [
                HOST,
                _enrich("vulns", "Open vulnerabilities on the host", "vulns.asset", "host"),
                HASH_TI,
                CONTAIN,
                _act("block_hash", "Block the file hash", "edr.block_hash", "file_hash"),
                TRIAGE,
            ],
            "guidance": "Preserve evidence before reimaging; check other hosts for the same hash.",
            "procedure": irp.MALWARE,
            "references": IR_REFS,
        },
    },
    {
        "key": "vx-pb-c2-block",
        "version": "1.0.0",
        "name": "Outbound command-and-control",
        "description": "Beaconing or C2 traffic: propose blocking the public destination for 7 "
        "days and containing the host.",
        "definition": {
            "trigger": {"signals_any": ["outbound_c2"], "min_severity": "medium"},
            "steps": [
                IP_REP,
                IP_TI,
                HOST,
                _act(
                    "block_ip",
                    "Block the C2 address for 7 days",
                    "network.block_ip",
                    "ip",
                    only_public=True,
                    params={"duration_minutes": 10080},
                ),
                CONTAIN,
            ],
        },
    },
    {
        "key": "vx-pb-exfiltration",
        "version": "1.1.0",
        "name": "Data exfiltration",
        "description": "Possible exfiltration: propose blocking the public destination and "
        "containing the source host.",
        "definition": {
            "trigger": {"signals_any": ["data_exfiltration"], "min_severity": "high"},
            "steps": [
                IP_REP,
                IP_TI,
                HOST,
                _act(
                    "block_ip", "Block the destination", "network.block_ip", "ip", only_public=True
                ),
                CONTAIN,
            ],
            "procedure": irp.DATA_LOSS,
            "references": IR_REFS,
        },
    },
    {
        "key": "vx-pb-lateral-movement",
        "version": "1.0.0",
        "name": "Lateral movement / credential access",
        "description": "Lateral movement, remote service creation or credential dumping: profile "
        "and propose containment of the hosts involved.",
        "definition": {
            "trigger": {
                "signals_any": ["lateral_movement", "remote_service_creation", "credential_access"],
                "min_severity": "high",
            },
            "steps": [HOST, CONTAIN],
            "max_targets": 3,
        },
    },
    {
        "key": "vx-pb-ti-ioc-block",
        "version": "1.0.0",
        "name": "Known-malicious indicator",
        "description": "An alert entity matches your threat intelligence: propose blocking only "
        "the matched public IPs (7 days) and file hashes.",
        "definition": {
            "trigger": {"ti_match": True, "min_severity": "low"},
            "steps": [
                IP_TI,
                IP_REP,
                HASH_TI,
                _act(
                    "block_ip",
                    "Block matched IPs for 7 days",
                    "network.block_ip",
                    "ip",
                    only_public=True,
                    only_malicious=True,
                    params={"duration_minutes": 10080},
                ),
                _act(
                    "block_hash",
                    "Block matched hashes",
                    "edr.block_hash",
                    "file_hash",
                    only_malicious=True,
                ),
            ],
        },
    },
]


# Incident types from the SOCFortress collection that had no VEXORA playbook yet.
BUILTIN += [
    {
        "key": "vx-pb-phishing",
        "version": "1.0.0",
        "name": "Phishing",
        "description": "Phishing or a malicious e-mail: check the links, domains, attachments "
        "and senders in threat intelligence; propose blocking only what intelligence confirms.",
        "definition": {
            "trigger": {
                "keywords_any": [
                    "phish",
                    "phishing",
                    "spear phishing",
                    "credential harvesting",
                    "malicious url",
                    "malicious link",
                    "malicious attachment",
                    "suspicious email",
                    "suspicious e-mail",
                ],
                "min_severity": "medium",
            },
            "steps": [
                URL_TI,
                DOMAIN_TI,
                IP_TI,
                HASH_TI,
                _act(
                    "block_ip",
                    "Block confirmed-malicious IPs for 7 days",
                    "network.block_ip",
                    "ip",
                    only_public=True,
                    only_malicious=True,
                    params={"duration_minutes": 10080},
                ),
                _act(
                    "block_hash",
                    "Block confirmed-malicious attachments",
                    "edr.block_hash",
                    "file_hash",
                    only_malicious=True,
                ),
            ],
            "max_targets": 10,
            "guidance": "Find out who clicked or entered credentials before closing: those "
            "accounts need a session revoke and a password reset.",
            "procedure": irp.PHISHING,
            "references": IR_REFS,
        },
    },
    {
        "key": "vx-pb-ransomware",
        "version": "1.0.0",
        "name": "Ransomware",
        "description": "Encryption activity, a ransom note or backup deletion: profile and "
        "propose containment of the hosts, block the encryptor hash and collect forensic "
        "triage.",
        "definition": {
            "trigger": {
                "keywords_any": [
                    "ransom",
                    "ransomware",
                    "ransom note",
                    "file encryption",
                    "mass encryption",
                    "shadow copy",
                    "shadow copies",
                    "vssadmin",
                    "wbadmin",
                    "bcdedit",
                    "lockbit",
                    "blackcat",
                    "akira",
                ],
                "min_severity": "high",
            },
            "steps": [
                HOST,
                HASH_TI,
                IP_TI,
                CONTAIN,
                _act("block_hash", "Block the encryptor hash", "edr.block_hash", "file_hash"),
                _act(
                    "block_ip",
                    "Block confirmed C2 addresses for 7 days",
                    "network.block_ip",
                    "ip",
                    only_public=True,
                    only_malicious=True,
                    params={"duration_minutes": 10080},
                ),
                TRIAGE,
            ],
            "max_targets": 10,
            "guidance": "Act fast but keep encrypted hosts powered on, and protect the backups "
            "first.",
            "procedure": irp.RANSOMWARE,
            "references": [irp.CISA_RANSOMWARE, *IR_REFS],
        },
    },
    {
        "key": "vx-pb-critical-incident",
        "version": "1.0.0",
        "name": "Critical incident",
        "description": "Any critical-severity alert: gather host, IP and indicator context so "
        "the incident lead starts with evidence. Proposes no action by itself.",
        "definition": {
            "trigger": {"min_severity": "critical"},
            "steps": [HOST, IP_REP, IP_TI, HASH_TI],
            "guidance": "Escalate to a P1 incident and follow the incident-type procedure.",
            "procedure": irp.CRITICAL,
            "references": IR_REFS,
        },
    },
]


OWASP_IR = "https://owasp.github.io/www-project-agentic-skills-top-10/incident-response"
OWASP_REFS = [
    {"title": "OWASP Agentic Skills Top 10: Incident Response Playbook", "url": OWASP_IR},
    {
        "title": "OWASP Agentic Skills Top 10 (project)",
        "url": "https://owasp.github.io/www-project-agentic-skills-top-10/",
    },
]
OWASP_ATTRIBUTION = (
    "Adapted from the OWASP Agentic Skills Top 10 Incident Response Playbook (March 2026), "
    "OWASP Foundation, CC BY-SA 4.0. Changes: condensed into VEXORA phases and checklists; "
    "vendor CLI commands and placeholder contacts left out."
)
# Words in SIEM/EDR alert titles that point at AI agents, agent skills, MCP servers or plugins.
AGENTIC = [
    "agent skill",
    "agentic",
    "ai agent",
    "llm agent",
    "ai skill",
    "malicious skill",
    "skill",
    "skills",
    "mcp",
    "mcp server",
    "model context protocol",
    "prompt injection",
    "openclaw",
    "claude code",
    "copilot extension",
    "agent plugin",
    "ai plugin",
]
SEV_TIMES = (
    "Response targets by severity (OWASP): critical 1 hour, high 4 hours, medium 1 business "
    "day, low 1 week."
)

BUILTIN += [
    {
        "key": "owasp-ast-malicious-skill",
        "version": "1.0.0",
        "default_enabled": True,
        "name": "OWASP: Malicious agent skill discovered",
        "description": "An AI agent skill, plugin or MCP server behaves maliciously (obfuscated "
        "payloads, credential harvesting, C2, persistence). Profiles the host, checks addresses "
        "and hashes against threat intelligence and proposes blocks only for matched indicators. "
        "Includes the OWASP response procedure.",
        "definition": {
            "trigger": {"keywords_any": AGENTIC, "min_severity": "medium"},
            "steps": [
                HOST,
                IP_REP,
                IP_TI,
                HASH_TI,
                _act(
                    "block_ip",
                    "Block matched C2 addresses for 7 days",
                    "network.block_ip",
                    "ip",
                    only_public=True,
                    only_malicious=True,
                    params={"duration_minutes": 10080},
                ),
                _act(
                    "block_hash",
                    "Block the matched skill file hash",
                    "edr.block_hash",
                    "file_hash",
                    only_malicious=True,
                ),
            ],
            "max_targets": 5,
            "guidance": SEV_TIMES + " Workflow: detect, analyse and classify, notify, contain, "
            "investigate, remediate, communicate, post-incident review.",
            "procedure": [
                {
                    "title": "Initial response",
                    "within": "15 minutes",
                    "steps": [
                        "Confirm the detection: which skill, plugin or MCP server, its source "
                        "(registry, repository) and version, and how many hosts/users run it.",
                        "Open or link a case and an incident with severity, skill id, platform, "
                        "time discovered and who reported it.",
                        "Assemble the team: security engineer (lead), platform administrator, "
                        "threat intelligence analyst, communications; legal if data is involved.",
                    ],
                },
                {
                    "title": "Analyse and classify",
                    "within": "30 minutes",
                    "steps": [
                        "Scan the skill content in an isolated environment.",
                        "Look for indicators of compromise: obfuscated or encoded payloads, "
                        "data exfiltration, command injection, credential harvesting, contact "
                        "with known C2, process modification or persistence, lateral movement.",
                        "Classify the incident (type, TTPs, severity) and estimate the number of "
                        "installations affected.",
                    ],
                },
                {
                    "title": "Notify and escalate",
                    "within": "30 minutes",
                    "steps": [
                        "Notify the SOC, management and legal with skill id, type, confidence, "
                        "status and actions already taken.",
                        "Ask the platform/registry operator to remove the skill, halt downloads "
                        "and notify users.",
                    ],
                },
                {
                    "title": "Contain and mitigate",
                    "within": "1 hour",
                    "steps": [
                        "Remove or disable the skill on every agent where it is installed.",
                        "Alert users: uninstall it, reset API keys and credentials it could "
                        "read, and check their data for unauthorised access.",
                        "Block installation of the skill (quarantine) until reviewed; review and "
                        "approve the blocks VEXORA proposed for matched addresses and hashes.",
                    ],
                },
                {
                    "title": "Investigate",
                    "within": "2 to 4 hours",
                    "steps": [
                        "Analyse the skill in detail: network calls (http, dns, sockets), "
                        "high-entropy strings, embedded secrets.",
                        "Record the indicators (domains, IPs, file hashes) in threat "
                        "intelligence so other alerts match them.",
                        "Establish scope and timeline: first install, first malicious "
                        "behaviour, affected users and platforms.",
                    ],
                },
                {
                    "title": "Remediate",
                    "within": "1 to 3 days",
                    "steps": [
                        "Support affected users with remediation steps and credential resets.",
                        "Clean affected agents: stop them, remove the skill and its cache, issue "
                        "new API keys, restart and verify a clean state (back up evidence "
                        "first).",
                        "Harden: stricter review and scanning of skills, behaviour monitoring, "
                        "2FA for publisher accounts.",
                    ],
                },
                {
                    "title": "Communicate",
                    "within": "ongoing",
                    "steps": [
                        "Status updates: hour 1 first notice, hour 4 removal complete, day 1 "
                        "incident report, week 1 review complete, month 1 prevention in place.",
                    ],
                },
                {
                    "title": "Post-incident review",
                    "within": "1 week",
                    "steps": [
                        "Blameless post-mortem: timeline, how it was detected and could it be "
                        "earlier, what worked, root cause (how the skill got in), preventive "
                        "actions, lessons learned.",
                    ],
                },
            ],
            "references": OWASP_REFS,
            "attribution": OWASP_ATTRIBUTION,
        },
    },
    {
        "key": "owasp-ast-skill-data-breach",
        "version": "1.0.0",
        "default_enabled": True,
        "name": "OWASP: Data breach via agent skill",
        "description": "An AI agent skill is used to exfiltrate data or credentials: stop the "
        "data flow by proposing a block of the public destination and containment of the host, "
        "with the OWASP breach procedure (evidence, credentials, regulators).",
        "definition": {
            "trigger": {
                "signals_any": ["data_exfiltration", "outbound_c2", "credential_access"],
                "keywords_any": AGENTIC,
                "min_severity": "high",
            },
            "steps": [
                IP_REP,
                IP_TI,
                HOST,
                _act(
                    "block_ip",
                    "Block the destination for 7 days",
                    "network.block_ip",
                    "ip",
                    only_public=True,
                    params={"duration_minutes": 10080},
                ),
                CONTAIN,
            ],
            "max_targets": 3,
            "guidance": SEV_TIMES + " Treat as critical until the data flow is stopped.",
            "procedure": [
                {
                    "title": "Stop the data flow and notify",
                    "within": "15 minutes",
                    "steps": [
                        "Approve the block of the destination address and isolate the "
                        "affected agent hosts.",
                        "Notify the affected users and the incident owner.",
                    ],
                },
                {
                    "title": "Contain and preserve evidence",
                    "within": "1 hour",
                    "steps": [
                        "Determine which data, accounts and systems the skill could reach.",
                        "Preserve logs and the skill package as evidence before any cleanup.",
                        "Revoke the credentials and API keys of every affected user.",
                    ],
                },
                {
                    "title": "Authorities and users",
                    "within": "1 day",
                    "steps": [
                        "Consult legal; notify regulators within the required timeframe "
                        "(typically 72 hours for personal data).",
                        "Send the data-breach notification to affected users and support them.",
                    ],
                },
                {
                    "title": "Investigate and remediate",
                    "within": "1 week",
                    "steps": [
                        "Full investigation and remediation; follow the malicious-skill playbook "
                        "for removal and cleanup.",
                        "Document every step for audit.",
                    ],
                },
                {
                    "title": "Prevent",
                    "within": "1 month",
                    "steps": ["Preventive measures and lessons learned."],
                },
            ],
            "references": OWASP_REFS,
            "attribution": OWASP_ATTRIBUTION,
        },
    },
    {
        "key": "owasp-ast-supply-chain",
        "version": "1.0.0",
        "default_enabled": True,
        "name": "OWASP: Skill supply-chain compromise",
        "description": "A compromised dependency or package used by agent skills: profile the "
        "host, check file hashes against threat intelligence and propose a block only for "
        "matched hashes, with the OWASP supply-chain procedure.",
        "definition": {
            "trigger": {
                "keywords_any": [
                    "supply chain",
                    "supply-chain",
                    "malicious package",
                    "compromised package",
                    "malicious dependency",
                    "compromised dependency",
                    "dependency confusion",
                    "typosquat",
                    "typosquatting",
                    "skill dependency",
                ],
                "min_severity": "medium",
            },
            "steps": [
                HOST,
                HASH_TI,
                _act(
                    "block_hash",
                    "Block matched package hashes",
                    "edr.block_hash",
                    "file_hash",
                    only_malicious=True,
                ),
            ],
            "guidance": SEV_TIMES,
            "procedure": [
                {
                    "title": "Detect",
                    "steps": [
                        "Scan the dependency tree of the affected skills.",
                        "Check each dependency's integrity and verify signatures.",
                        "Check for known vulnerabilities and behavioural changes between versions.",
                    ],
                },
                {
                    "title": "Respond",
                    "steps": [
                        "Isolate (pin away from) the affected versions.",
                        "Notify the owners of dependent skills and provide patched versions.",
                        "Add the indicators to threat intelligence and inform users.",
                    ],
                },
            ],
            "references": OWASP_REFS,
            "attribution": OWASP_ATTRIBUTION,
        },
    },
]


async def sync_builtin(db: AsyncSession) -> dict[str, int]:
    """Install or update built-in playbooks; keeps each one's enabled state."""
    existing = {p.key: p for p in (await db.scalars(select(Playbook))).all()}
    n = 0
    for b in BUILTIN:
        d = Definition.model_validate(b["definition"]).model_dump()
        sha = _sha(d)
        p = existing.get(b["key"])
        if p is None:
            db.add(
                Playbook(
                    id=uuid.uuid4(),
                    key=b["key"],
                    name=b["name"],
                    description=b["description"],
                    version=b["version"],
                    source="builtin",
                    definition=d,
                    sha256=sha,
                    # a few built-ins are on from the first install: they only enrich and
                    # propose actions that still need four-eyes approval
                    enabled=bool(b.get("default_enabled")),
                    enabled_at=utcnow() if b.get("default_enabled") else None,
                )
            )
            n += 1
        elif p.sha256 != sha or p.version != b["version"]:
            p.name, p.description, p.version, p.definition, p.sha256 = (
                b["name"],
                b["description"],
                b["version"],
                d,
                sha,
            )
            p.updated_at = utcnow()
            n += 1
    await db.commit()
    return {"playbooks": len(BUILTIN), "changed": n}


def validate_definition(raw: dict[str, Any]) -> dict[str, Any]:
    try:
        return Definition.model_validate(raw).model_dump()
    except ValidationError as exc:
        raise ValidationFailed(
            "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors()[:5])
        ) from exc


# --------------------------------------------------------------------------- matching


def _values(entities: list[dict[str, Any]], kind: str, limit: int) -> list[str]:
    out: list[str] = []
    for e in entities:
        v = str(e.get("value") or "").strip()
        if e.get("type") == kind and v and v not in out:
            out.append(v)
    return out[:limit]


def _public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def keyword_hit(keywords: list[str], alert: Alert) -> bool:
    text = " ".join([alert.title or "", *(alert.rule_groups or [])]).lower()
    return any(re.search(rf"(?<![a-z0-9]){re.escape(k)}(?![a-z0-9])", text) for k in keywords)


async def matches(db: AsyncSession, d: dict[str, Any], alert: Alert) -> bool:
    t = d["trigger"]
    if SEVERITY_ORDER.index(alert.severity) < SEVERITY_ORDER.index(t["min_severity"]):
        return False
    if (
        t["categories"]
        and alert.category not in t["categories"]
        and not (t["signals_any"] and set(alert.signals or []) & set(t["signals_any"]))
    ):
        return False
    if (
        t["signals_any"]
        and not set(alert.signals or []) & set(t["signals_any"])
        and not (t["categories"] and alert.category in t["categories"])
    ):
        return False
    if t.get("keywords_any") and not keyword_hit(t["keywords_any"], alert):
        return False
    if t["ti_match"]:
        from vexora.threat_intelligence.threat_intel.service import matches_for

        if not await matches_for(db, list(alert.entities or [])):
            return False
    return True


# --------------------------------------------------------------------------- running


async def run(
    db: AsyncSession,
    p: Playbook,
    alert: Alert,
    actor: Actor,
    trigger: str,
    build: rsvc.Builder | None = None,
) -> PlaybookRun:
    from vexora.ai_intelligence.skills.tools import TOOLS, Context, ToolError

    build = build or rsvc.isvc.build_adapter
    d = p.definition
    pid, pkey, pname, pver = p.id, p.key, p.name, p.version
    alert_id, alert_title = alert.id, alert.title
    entities = list(alert.entities or [])
    r = PlaybookRun(
        id=uuid.uuid4(),
        playbook_id=p.id,
        playbook_key=p.key,
        playbook_version=p.version,
        alert_id=alert.id,
        trigger=trigger,
        started_by_id=actor.user_id,
        started_by_label=actor.label,
        status="running",
        steps=[],
        created_at=utcnow(),
    )
    db.add(r)
    await db.commit()  # claims the (playbook, alert) pair for automatic runs
    run_id = r.id
    ctx = Context(
        db=db,
        permissions=frozenset(
            {"threat_intel.read", "attack_graph.read", "vulnerabilities.read", "alerts.read"}
        ),
        actor=actor,
        user_id=actor.user_id,
        ai_available=False,
    )
    verdict: dict[str, bool] = {}  # value -> known malicious
    steps: list[dict[str, Any]] = []
    proposed = 0
    for s in d["steps"]:
        values = _values(entities, s["for_each"], d["max_targets"])
        if s["only_public"]:
            values = [v for v in values if _public(v)]
        out: dict[str, Any] = {"id": s["id"], "title": s["title"], "kind": s["kind"], "items": []}
        if s["kind"] == "enrich":
            for v in values:
                try:
                    res = await TOOLS[s["tool"]].run(ctx, v)
                except ToolError as exc:
                    out["items"].append({"value": v, "error": str(exc)})
                    continue
                bad = bool(res.get("matched")) or any(
                    (x.get("score") or 0) >= MALICIOUS_SCORE for x in res.get("reputation") or []
                )
                verdict[v] = verdict.get(v, False) or bad
                out["items"].append({"value": v, "result": res, "malicious": bad})
        else:
            if s["only_malicious"]:
                for v in values:
                    if v not in verdict:
                        res = await TOOLS["ti.lookup"].run(ctx, v)
                        verdict[v] = bool(res.get("matched"))
                skipped = [v for v in values if not verdict.get(v)]
                out["items"] += [
                    {"value": v, "skipped": "no threat-intelligence match"} for v in skipped
                ]
                values = [v for v in values if verdict.get(v)]
            conns = await rsvc.connectors_for(db, s["capability"])
            if values and not conns:
                out["items"].append(
                    {
                        "skipped": "no enabled, validated connector supports "
                        f"'{CAPABILITIES[s['capability']].label}'"
                    }
                )
            for v in values:
                for c in conns:
                    try:
                        a = await rsvc.request(
                            db,
                            actor,
                            capability=s["capability"],
                            connector_id=c.id,
                            target=v,
                            params=s["params"],
                            alert_id=alert_id,
                            playbook_run_id=run_id,
                            reason=f"Playbook '{pname}' v{pver}, step '{s['title']}', "
                            f"alert: {alert_title[:200]}",
                            build=build,
                        )
                        out["items"].append(
                            {
                                "value": v,
                                "connector": c.name,
                                "action_id": str(a.id),
                                "status": a.status,
                            }
                        )
                        proposed += 1
                    except AppError as exc:
                        out["items"].append(
                            {"value": v, "connector": c.name, "skipped": exc.message[:300]}
                        )
        if not values and not out["items"]:
            out["items"].append(
                {
                    "skipped": f"no {s['for_each']} in the alert"
                    + (" (public only)" if s["only_public"] else "")
                }
            )
        steps.append(out)
    r = await db.get(PlaybookRun, run_id) or r
    # Enrichment results carry datetimes (e.g. first/last seen of a TI match): store JSON-safe.
    r.steps = json.loads(json.dumps(steps, default=str))
    r.status = "completed"
    r.summary = (
        f"{proposed} action(s) awaiting approval"
        if proposed
        else "evidence gathered; no action proposed"
    )
    r.finished_at = utcnow()
    audit.record(
        db,
        category="response",
        action="playbook.run",
        actor=actor,
        resource_type="playbook",
        resource_id=pid,
        details={
            "playbook": pkey,
            "version": pver,
            "alert": str(alert_id),
            "trigger": trigger,
            "proposed": proposed,
        },
    )
    await db.commit()
    return r


async def run_auto(db: AsyncSession, build: rsvc.Builder | None = None) -> int:
    """Run enabled playbooks on newly ingested alerts (each pair once)."""
    started = 0
    for p in (await db.scalars(select(Playbook).where(Playbook.enabled.is_(True)))).all():
        since = max(p.enabled_at or utcnow(), utcnow() - AUTO_WINDOW)
        if p.auto_cursor:
            since = max(since, p.auto_cursor - OVERLAP)
        done = exists().where(
            and_(
                PlaybookRun.playbook_id == p.id,
                PlaybookRun.alert_id == Alert.id,
                PlaybookRun.trigger == "auto",
            )
        )
        alerts = (
            await db.scalars(
                select(Alert)
                .where(Alert.ingested_at >= since, ~done)
                .order_by(Alert.ingested_at)
                .limit(MAX_AUTO_PER_CYCLE)
            )
        ).all()
        pid, key, definition, newest = p.id, p.key, p.definition, None
        for aid, ingested in [(a.id, a.ingested_at) for a in alerts]:
            newest = ingested
            a = await db.get(Alert, aid)  # reloads after a rollback below
            pb = await db.get(Playbook, pid)
            if a is None or pb is None or not await matches(db, definition, a):
                continue
            try:
                await run(db, pb, a, Actor.system(f"playbook:{key}"), "auto", build)
                started += 1
            except IntegrityError:
                await db.rollback()  # another worker took this pair
            except Exception:
                log.exception("playbook run crashed", extra={"playbook": key})
                await db.rollback()
        if newest is not None:
            fresh = await db.get(Playbook, pid)
            if fresh is not None:
                fresh.auto_cursor = newest
                await db.commit()
    return started
