---
name: containment-decision
description: Decide whether, what and how to contain during an active incident - host isolation, account disablement, IP or hash blocking - weighing evidence strength against business disruption, and phrase it as a recommendation a human approves.
license: Proprietary (Clarus-IT)
metadata:
  version: "1.0.0"
  author: VEXORA (Clarus-IT)
  category: incident-response
---

# Containment decision

Use when an incident or a high-confidence alert may need containment. You recommend; a human approves and executes (VEXORA response actions use four-eyes approval).

## 1. Establish what is confirmed

List, with the evidence id for each:
- **Affected assets**: hosts, accounts, IPs, workloads.
- **Observed behaviour**: execution, persistence, credential access, lateral movement, exfiltration, encryption.
- **What is not known yet**, stated as a gap, never as a fact.

## 2. Score the urgency

| Signal | Urgency |
|---|---|
| Active encryption, mass deletion, data leaving the network now | Immediate |
| Confirmed credential theft or lateral movement in progress | High |
| Confirmed malware on a single host, no spread observed | Medium |
| Suspicious but unconfirmed activity | Low: investigate first, do not contain |

## 3. Pick the narrowest effective action

Prefer the least disruptive action that stops the behaviour:

1. **Block an indicator** (IP, domain, hash) when the threat is external and the indicator is specific. Check that the indicator is not shared infrastructure (CDN, cloud provider ranges, corporate proxy).
2. **Disable or reset an account** when credentials are compromised. Check whether it is a service account first; disabling a service account can stop production.
3. **Isolate a host** when malware runs on it or it is used as a pivot. For servers, name the business service that will be interrupted.
4. **Isolate a network segment** only for confirmed spread across several hosts.

For each recommended action state: the target, why this target, the expected disruption, how to undo it (release host, re-enable account, unblock) and a suggested expiry for blocks.

## 4. Before recommending, check

- Is the target a domain controller, hypervisor, core network device or other critical asset? Then recommend escalation to the incident lead instead of direct isolation.
- Is there a pending or recent response action on the same target? Do not duplicate it.
- Would containment alert the attacker before evidence is preserved? If so, recommend evidence collection first (memory, logs) when the urgency allows it.

## 5. Output

1. One line: contain now / contain after evidence collection / do not contain yet.
2. The ordered list of recommended actions with target, reason, disruption, rollback.
3. What to verify after containment (no new alerts from the host, no new logons with the account).
4. Open questions for the analyst.
