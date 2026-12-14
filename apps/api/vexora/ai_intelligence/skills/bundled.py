"""Skills shipped with VEXORA (provenance: bundled with the image). Product-neutral: they work
with whichever SIEM and TI sources a customer has connected."""

from __future__ import annotations

from typing import Any

AI_STEP_NOTE = (
    "Write for a SOC analyst. State clearly when sources returned nothing and that no match "
    "is not proof of safety."
)

BUNDLED: list[dict[str, Any]] = [
    {
        "schema_version": 1,
        "key": "vexora.ioc-triage",
        "name": "Indicator triage",
        "version": "1.0.0",
        "publisher": "VEXORA",
        "description": "What your threat intelligence, IP reputation and alerts say about an "
        "IP, domain, URL, hash or e-mail, with an optional AI summary.",
        "inputs": {"indicator": {"type": "indicator", "label": "Indicator"}},
        "permissions": ["threat_intel.read", "alerts.read", "ai.execute"],
        "steps": [
            {
                "id": "ti",
                "tool": "ti.lookup",
                "title": "Threat intelligence match",
                "with": {"value": "{{ inputs.indicator }}"},
            },
            {
                "id": "rep",
                "tool": "ti.ip_reputation",
                "title": "IP reputation",
                "with": {"ip": "{{ inputs.indicator }}"},
                "when": {"input": "indicator", "kind_in": ["ip"]},
            },
            {
                "id": "alerts",
                "tool": "alerts.search",
                "title": "Alerts involving it (7 days)",
                "with": {"value": "{{ inputs.indicator }}", "hours": 168, "limit": 25},
            },
            {
                "id": "summary",
                "tool": "ai.summarize",
                "title": "AI summary",
                "optional": True,
                "when": {"ai_available": True},
                "with": {
                    "instructions": "Assess whether this indicator is malicious and whether it "
                    "affected this environment. " + AI_STEP_NOTE,
                    "evidence": {
                        "intel": "{{ steps.ti }}",
                        "reputation": "{{ steps.rep }}",
                        "alerts": "{{ steps.alerts }}",
                    },
                },
            },
        ],
        "output": {
            "intel": "steps.ti",
            "reputation": "steps.rep",
            "alerts": "steps.alerts",
            "summary": "steps.summary",
        },
        "tags": ["triage", "threat-intel"],
    },
    {
        "schema_version": 1,
        "key": "vexora.host-exposure",
        "name": "Host exposure review",
        "version": "1.0.0",
        "publisher": "VEXORA",
        "description": "A host's prioritised vulnerabilities, recent alerts and history in one "
        "view, with an optional AI summary of the risk.",
        "inputs": {"host": {"type": "host", "label": "Host"}},
        "permissions": ["vulnerabilities.read", "alerts.read", "attack_graph.read", "ai.execute"],
        "steps": [
            {
                "id": "vulns",
                "tool": "vulns.asset",
                "title": "Active vulnerabilities",
                "with": {"host": "{{ inputs.host }}"},
            },
            {
                "id": "alerts",
                "tool": "alerts.search",
                "title": "Alerts on the host (7 days)",
                "with": {"value": "{{ inputs.host }}", "hours": 168, "limit": 25},
            },
            {
                "id": "profile",
                "tool": "entity.profile",
                "title": "History in VEXORA",
                "with": {"value": "{{ inputs.host }}"},
            },
            {
                "id": "summary",
                "tool": "ai.summarize",
                "title": "AI summary",
                "optional": True,
                "when": {"ai_available": True},
                "with": {
                    "instructions": "Summarise the host's exposure: exploitable vulnerabilities "
                    "first, then suspicious activity, then what to fix. " + AI_STEP_NOTE,
                    "evidence": {
                        "vulnerabilities": "{{ steps.vulns }}",
                        "alerts": "{{ steps.alerts }}",
                        "profile": "{{ steps.profile }}",
                    },
                },
            },
        ],
        "output": {
            "vulnerabilities": "steps.vulns",
            "alerts": "steps.alerts",
            "summary": "steps.summary",
        },
        "tags": ["exposure", "vulnerabilities"],
    },
    {
        "schema_version": 1,
        "key": "vexora.account-review",
        "name": "Account activity review",
        "version": "1.0.0",
        "publisher": "VEXORA",
        "description": "Recent alerts and history for a user account, with an optional AI "
        "assessment of whether it looks compromised.",
        "inputs": {
            "user": {"type": "user", "label": "Account"},
            "hours": {
                "type": "integer",
                "label": "Look back (hours)",
                "required": False,
                "default": 168,
                "min": 1,
                "max": 720,
            },
        },
        "permissions": ["alerts.read", "attack_graph.read", "ai.execute"],
        "steps": [
            {
                "id": "alerts",
                "tool": "alerts.search",
                "title": "Alerts involving the account",
                "with": {"value": "{{ inputs.user }}", "hours": "{{ inputs.hours }}", "limit": 50},
            },
            {
                "id": "profile",
                "tool": "entity.profile",
                "title": "History in VEXORA",
                "with": {"value": "{{ inputs.user }}"},
            },
            {
                "id": "summary",
                "tool": "ai.summarize",
                "title": "AI assessment",
                "optional": True,
                "when": {"ai_available": True},
                "with": {
                    "instructions": "Assess whether this account shows signs of compromise or "
                    "misuse (failed/successful logins, unusual hosts, privilege use). "
                    + AI_STEP_NOTE,
                    "evidence": {"alerts": "{{ steps.alerts }}", "profile": "{{ steps.profile }}"},
                },
            },
        ],
        "output": {
            "alerts": "steps.alerts",
            "profile": "steps.profile",
            "summary": "steps.summary",
        },
        "tags": ["identity"],
    },
    {
        "schema_version": 1,
        "key": "vexora.siem-sweep",
        "name": "SIEM sweep for a value",
        "version": "1.0.0",
        "publisher": "VEXORA",
        "description": "Searches every connected SIEM for an exact value over the last hours "
        "(read-only, bounded) and checks it against threat intelligence.",
        "inputs": {
            "value": {"type": "indicator", "label": "Value"},
            "hours": {
                "type": "integer",
                "label": "Look back (hours)",
                "required": False,
                "default": 24,
                "min": 1,
                "max": 24,
            },
        },
        "permissions": ["threat_hunting.execute", "threat_intel.read"],
        "steps": [
            {
                "id": "siem",
                "tool": "siem.find_value",
                "title": "Search connected SIEMs",
                "with": {"value": "{{ inputs.value }}", "hours": "{{ inputs.hours }}"},
            },
            {
                "id": "ti",
                "tool": "ti.lookup",
                "title": "Threat intelligence match",
                "with": {"value": "{{ inputs.value }}"},
            },
        ],
        "output": {"siem": "steps.siem", "intel": "steps.ti"},
        "tags": ["hunting"],
    },
]
