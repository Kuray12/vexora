# Third-party notices

## AiSOC (MIT License)

Parts of the SIEM connector adapters in `apps/api/vexora/integrations/connectors/`
(`splunk.py`, `qradar.py`, `sentinel.py`, `elastic.py`, and the `_doc`
pagination tie-breaker in `wazuh.py`) are adapted from AiSOC
(https://github.com/beenuar/AiSOC), commit
`5f64fb73d909a76f5866e6a322d8e668a4d13822`, files under
`services/connectors/app/connectors/`. The adaptations were rewritten for the
VEXORA connector contract, with certificate pinning instead of an option to
disable TLS verification, plus incremental cursors and database
de-duplication.

```
MIT License

Copyright (c) 2024-present AiSOC contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## IBM Plex Sans and IBM Plex Mono (SIL Open Font License 1.1)

The web interface's typefaces, installed from npm as `@fontsource-variable/ibm-plex-sans` and `@fontsource/ibm-plex-mono` (Copyright IBM Corp., https://github.com/IBM/plex) and served from the application, not from a third-party CDN.

## Geist fonts (SIL Open Font License 1.1)

Embedded in PDF reports; see `apps/api/vexora/reporting/reports/assets/fonts/OFL-LICENSE.txt`.

## pySigma and pySigma-backend-elasticsearch (LGPL)

The API uses these as unmodified Python libraries, installed from PyPI, to
validate Sigma rules and convert them to Lucene queries for read-only backtests:

- pySigma 1.5.1 (https://github.com/SigmaHQ/pySigma), LGPL-2.1-only;
- pySigma-backend-elasticsearch 2.1.1
  (https://github.com/SigmaHQ/pySigma-backend-elasticsearch), LGPL-3.0-only.
- pySigma-backend-splunk 2.1.0 (https://github.com/SigmaHQ/pySigma-backend-splunk), LGPL-2.1-only;
- pySigma-backend-kusto 1.0.1 (https://github.com/AttackIQ/pySigma-backend-kusto), LGPL-3.0-only
  (Microsoft Sentinel / Azure Monitor and ASIM pipelines).

The QRadar AQL conversion (`apps/api/vexora/threat_intelligence/detection/aql.py`) is VEXORA's own code built on
pySigma's `TextQueryBackend`; the community QRadar backend is not used.

They are loaded dynamically and can be replaced by a compatible version. Their
source and licence texts are available at the URLs above and in the installed
package metadata.

## SigmaHQ rules (Detection Rule License 1.1)

`apps/api/vexora/threat_intelligence/detection/builtin/` bundles the SigmaHQ release r2026-07-01
(`sigma_all_rules.zip`, https://github.com/SigmaHQ/sigma, commit
`552f3fee420ef232a8e5790c4fae591847e32347`). The rules are licensed under the
Detection Rule License (DRL) 1.1; its full text is in
`apps/api/vexora/threat_intelligence/detection/builtin/LICENSE.Detection.Rules.md`
(https://github.com/SigmaHQ/Detection-Rule-License).

As the DRL requires:
- every rule is shown with its author(s) and a link to the rule in the SigmaHQ repository;
- every alert or match produced by a library rule retains the rule author (`_vexora_sigma.author`, shown in the alert's Detections section);
- rules copied for editing keep the original author and a "derived" reference.

## ThreatDefence Agentic Attack Detections (MIT License)

`apps/api/vexora/threat_intelligence/detection/builtin/agentic/` bundles the Sigma rules
(`frameworks/*/sigma`, `behaviors/sigma`, `general/sigma`) of
https://github.com/ThreatDefence/agentic-attack-detections at commit
`b82d006120895ca3d144436abde925d5ae191114` (after release 2.15.1), pinned by SHA-256 in
`manifest.json`. Copyright (c) 2026 ThreatDefence Pty Ltd and contributors, MIT License; the
full text is in `builtin/agentic/LICENSE` and inside the bundled zip. Every rule is shown with
its author(s) and a link to the rule at that commit, and matches carry `_vexora_sigma.license = MIT`.

## Community security skills (SKILL.md)

`apps/api/vexora/ai_intelligence/skills/community/` bundles 17 SKILL.md files, selected and read by VEXORA, pinned to an upstream commit and verified by SHA-256 at load. They are redistributed unmodified under their licences; the full licence texts are in `apps/api/vexora/ai_intelligence/skills/community/licenses/`. Each installed skill shows its source URL and licence.

| Skill | Repository | Commit | Licence |
|---|---|---|---|
| jaskaranhundal.incident-classification | jaskaranhundal/usap-skills | `1e0c636ac5c2` | MIT (per skill front matter); repository: Apache-2.0 |
| meltedinhex.enriching-iocs-with-threat-intel-sources | meltedinhex/analyst-ai-pack | `da7600a745bb` | Apache-2.0 |
| mukul975.analyzing-email-headers-for-phishing-investigation | mukul975/Anthropic-Cybersecurity-Skills | `54a798831d22` | Apache-2.0 |
| briiirussell.incident-triage | briiirussell/cybersecurity-skills | `b19875422c13` | MIT |
| meltedinhex.hunting-anomalous-authentication-patterns | meltedinhex/analyst-ai-pack | `da7600a745bb` | Apache-2.0 |
| mukul975.analyzing-web-server-logs-for-intrusion | mukul975/Anthropic-Cybersecurity-Skills | `54a798831d22` | Apache-2.0 |
| briiirussell.threat-hunting | briiirussell/cybersecurity-skills | `b19875422c13` | MIT |
| meltedinhex.building-a-threat-hunt-hypothesis | meltedinhex/analyst-ai-pack | `da7600a745bb` | Apache-2.0 |
| meltedinhex.hunting-c2-beaconing-with-frequency-analysis | meltedinhex/analyst-ai-pack | `da7600a745bb` | Apache-2.0 |
| meltedinhex.hunting-ransomware-precursor-behavior | meltedinhex/analyst-ai-pack | `da7600a745bb` | Apache-2.0 |
| meltedinhex.hunting-from-a-threat-intel-report | meltedinhex/analyst-ai-pack | `da7600a745bb` | Apache-2.0 |
| briiirussell.malware-triage | briiirussell/cybersecurity-skills | `b19875422c13` | MIT |
| meltedinhex.extracting-iocs-from-analysis-output | meltedinhex/analyst-ai-pack | `da7600a745bb` | Apache-2.0 |
| jaskaranhundal.threat-intelligence | jaskaranhundal/usap-skills | `1e0c636ac5c2` | MIT (per skill front matter); repository: Apache-2.0 |
| jaskaranhundal.metrics-reporting | jaskaranhundal/usap-skills | `1e0c636ac5c2` | MIT (per skill front matter); repository: Apache-2.0 |
| briiirussell.soc-operations | briiirussell/cybersecurity-skills | `b19875422c13` | MIT |
| briiirussell.siem-detection | briiirussell/cybersecurity-skills | `b19875422c13` | MIT |

Copyright notices: briiirussell/cybersecurity-skills, Copyright (c) 2026 Bri Russell (MIT); the Apache-2.0 repositories are © their respective authors (no NOTICE files were present at the pinned commits).

## AsyncSSH (Eclipse Public License 2.0 or GPL-2.0-or-later)

`asyncssh` (https://github.com/ronf/asyncssh) is used, unmodified, as a library for the Huawei USG / HiSecEngine SSH connector. It is distributed under the Eclipse Public License v2.0 (with the GPL-2.0-or-later secondary licence); VEXORA uses it under the EPL-2.0.

## AWS SDK for Python: boto3 / botocore / s3transfer (Apache License 2.0)

Used, unmodified, as the S3 client for storage providers. https://github.com/boto/boto3

## python-multipart (Apache License 2.0)

Multipart form parsing for evidence uploads (FastAPI). https://github.com/Kludex/python-multipart

