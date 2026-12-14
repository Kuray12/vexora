"""Field mappings beyond Windows/auditd: generic Sysmon categories, web/proxy, Linux, CloudTrail."""

from __future__ import annotations

import yaml

from vexora.threat_intelligence.detection import sigma

GENERIC_PROC = """
title: Generic attack tool
id: 0b7a4a1e-1111-4c1d-9a51-000000000001
status: experimental
logsource:
    category: process_creation
detection:
    sel:
        CommandLine|contains: 'hexstrike_server'
    condition: sel
level: high
tags: [attack.t1059]
"""

WEB = """
title: Agent user agent on a web server
id: 0b7a4a1e-1111-4c1d-9a51-000000000002
status: experimental
logsource:
    category: webserver
detection:
    sel:
        cs-user-agent|startswith: 'artex-recon/'
        cs-uri-query|contains: 'artex_probe'
        cs-method: GET
    condition: sel
level: high
tags: [attack.t1595]
"""

PROXY_UNMAPPED = """
title: Proxy rule with a cookie field
id: 0b7a4a1e-1111-4c1d-9a51-000000000003
status: experimental
logsource:
    category: proxy
detection:
    sel:
        c-uri|contains: '/x'
        cs-cookie|contains: 'sess'
    condition: sel
level: low
tags: [attack.t1071]
"""

LINUX = """
title: Linux agent tool
id: 0b7a4a1e-1111-4c1d-9a51-000000000004
status: experimental
logsource:
    product: linux
    category: process_creation
detection:
    sel:
        Image|endswith: '/nuclei'
        CommandLine|contains: '-silent'
    condition: sel
level: medium
tags: [attack.t1595]
"""

TRAIL = """
title: CloudTrail denied sweep base
id: 0b7a4a1e-1111-4c1d-9a51-000000000005
status: experimental
logsource:
    product: aws
    service: cloudtrail
detection:
    sel:
        errorCode: AccessDenied
        requestParameters.filterPattern|contains: 'secret'
    condition: sel
level: low
tags: [attack.t1580]
"""


def test_generic_sysmon_category_runs_as_windows_and_keeps_stored_logsource() -> None:
    norm = yaml.safe_load(sigma.normalize(GENERIC_PROC))
    assert norm["logsource"] == {"category": "process_creation", "product": "windows"}
    assert sigma.normalize(LINUX) == LINUX  # a product is never overridden
    support, compiled = sigma.analyze(GENERIC_PROC)
    assert support["wazuh"] == {"ok": True, "needs": "windows_sysmon", "reason": None}
    assert "data.win.eventdata.commandLine:*hexstrike_server*" in compiled["wazuh"]
    assert "process.command_line" in compiled["elastic"]
    assert "logsource:\n    category: process_creation\n" in GENERIC_PROC  # input untouched


def test_web_rule_maps_to_wazuh_decoder_and_ecs() -> None:
    support, compiled = sigma.analyze(WEB)
    assert support["wazuh"]["ok"] and support["wazuh"]["needs"] == "web"
    w = compiled["wazuh"]
    assert 'full_log:"artex-recon/"' in w  # header -> phrase in the raw log line
    assert "data.url:*artex_probe*" in w and "data.protocol:GET" in w
    e = compiled["elastic"]
    assert "user_agent.original:artex\\-recon\\/*" in e and "url.query:*artex_probe*" in e
    assert not support["splunk"]["ok"] and "web server / proxy" in support["splunk"]["reason"]
    q, notes = sigma.convert(WEB, "wazuh")
    assert q == w and any("archives" in n for n in notes)


def test_unmapped_field_is_not_run() -> None:
    support, compiled = sigma.analyze(PROXY_UNMAPPED)
    assert not support["wazuh"]["ok"] and "cs-cookie" in support["wazuh"]["reason"]
    assert "wazuh" not in compiled


def test_linux_process_rule_runs_on_elastic_only() -> None:
    support, compiled = sigma.analyze(LINUX)
    assert not support["wazuh"]["ok"] and "auditd" in support["wazuh"]["reason"]
    assert support["elastic"] == {"ok": True, "needs": "linux", "reason": None}
    assert "process.executable:*\\/nuclei" in compiled["elastic"]
    assert "process.command_line:*\\-silent*" in compiled["elastic"]


def test_cloudtrail_maps_to_wazuh_aws_module_and_ecs() -> None:
    support, compiled = sigma.analyze(TRAIL)
    assert support["wazuh"]["needs"] == "cloudtrail" and support["wazuh"]["ok"]
    assert "data.aws.errorCode:AccessDenied" in compiled["wazuh"]
    assert "data.aws.requestParameters.filterPattern:*secret*" in compiled["wazuh"]
    e = compiled["elastic"]
    assert "aws.cloudtrail.error_code:AccessDenied" in e
    assert "aws.cloudtrail.flattened.request_parameters.filterPattern:*secret*" in e


def test_raw_phrases() -> None:
    assert sigma.raw_phrases(r"full_log:*foo\ bar*") == 'full_log:"foo bar"'
    assert (
        sigma.raw_phrases(r"full_log:(a\/* OR *b) AND data.url:*x*")
        == 'full_log:("a/" OR "b") AND data.url:*x*'
    )
    assert sigma.raw_phrases("full_log:*a*b*") == "full_log:*a*b*"  # inner wildcard kept
