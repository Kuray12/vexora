---
name: false-positive-tuning
description: Decide whether a noisy alert is a false positive, explain why in evidence terms, and propose the narrowest safe suppression (a VEXORA triage pattern or a rule tuning) without hiding real attacks.
license: Proprietary (Clarus-IT)
metadata:
  version: "1.0.0"
  author: VEXORA (Clarus-IT)
  category: triage
---

# False-positive identification and tuning

## Is it benign?

An alert is a likely false positive only when **all** of these hold:
1. **Expected actor**: the user, host or process is known to do this (backup jobs, monitoring agents, patch tools, admins during change windows).
2. **Expected pattern**: it repeats with a stable rhythm (same hour, same interval) and the same parameters.
3. **No escalation around it**: no related alerts on the same asset within the hour (new services, credential access, outbound connections to rare destinations).
4. **No threat intelligence match** on the involved IPs, domains or hashes.

If any one fails, it is not a false positive yet: say which check failed.

Typical benign sources: vulnerability scanners, configuration management (Ansible, SCCM), backup software, EDR self-activity, health checks hitting web servers, users mistyping passwords a few times.

## Volume is not evidence

Thousands of identical alerts usually mean noise, but attackers also blend into noise. Look for the outlier inside the noise: a different source IP, a new hour, a success after many failures, a new parent process.

## Propose the narrowest suppression

Prefer, in order:
1. **Rule ID + asset** (one host).
2. **Rule ID + entity** (one source IP, one service account).
3. **Rule ID + asset pattern** (`backup-*`), only if every matching host has the same role.
4. **Rule ID alone**: only for rules that never fire on real attacks in this environment. Say so explicitly.

Always propose an expiry (for example 30 days) for suppressions tied to a temporary activity, and recommend testing the pattern against the last 7 days before saving it (VEXORA Auto Triage shows the exact number of alerts it would close). Critical alerts are never closed by a pattern.

## Output

- Verdict: likely false positive / not a false positive / needs more data.
- The four checks above with their result and evidence id.
- The suggested pattern (rule ID, asset or entity, expiry) and why it is narrow enough.
- What would make you revisit the suppression.
