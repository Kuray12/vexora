---
name: linux-auth-analysis
description: Analyse Linux authentication alerts (SSH, PAM, sudo, su) - tell brute force, password spraying and credential stuffing from normal logons, and spot the successful logon or privilege escalation that matters.
license: Proprietary (Clarus-IT)
metadata:
  version: "1.0.0"
  author: VEXORA (Clarus-IT)
  category: authentication
---

# Linux authentication analysis

## Event meaning (Wazuh rule groups and syslog)

| Event | Meaning |
|---|---|
| `sshd` authentication failure / invalid user | Failed SSH logon; "invalid user" means the account does not exist |
| `sshd` accepted password / publickey | Successful SSH logon |
| PAM session opened / closed | A session started or ended (cron and services open sessions too) |
| `sudo` command / incorrect password | Privilege use or failed elevation |
| `su` to root | Switch to root |
| New user / group added, `authorized_keys` changed | Persistence |

## Classify the pattern

- **Brute force**: many failures, one source, one or few accounts, short interval.
- **Password spraying**: many accounts, few attempts each, one or few sources.
- **Credential stuffing**: many sources, many accounts, often real user names.
- **Scanning noise**: invalid users like `admin`, `test`, `oracle` from internet IPs, no success.
- **Normal**: few failures followed by success from the user's usual source and hour.

## What matters most

1. **A success after failures from the same source**: possible compromise. Highest priority.
2. **Logon from a new source or country** for an account that normally logs on from one place.
3. **Root or service account logons over SSH**, or `sudo` to a shell right after logon.
4. **Persistence after logon**: new user, new key in `authorized_keys`, new cron job, new systemd service.
5. **PAM "session opened" for root by cron** alone is routine; do not escalate it without other signals.

## Checks

- Is the source internal or external? External sources: check reputation and threat intelligence.
- Is the host exposed to the internet on port 22?
- How many distinct accounts and sources in the window, and did any attempt succeed?

## Output

- Pattern name and verdict (noise / attack attempt / likely compromise).
- Source, targeted accounts, counts, first and last seen, success yes or no, with evidence ids.
- Recommended next steps: block the source, reset the account, review `authorized_keys`, restrict SSH exposure, or tune a noise pattern.
