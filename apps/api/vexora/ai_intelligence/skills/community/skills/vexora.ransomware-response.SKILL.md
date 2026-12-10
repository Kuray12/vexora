---
name: ransomware-response
description: Recognise ransomware and its precursors in alerts, scope the blast radius, and drive the first hours of the response - containment priorities, evidence to preserve, recovery and communication checkpoints.
license: Proprietary (Clarus-IT)
metadata:
  version: "1.0.0"
  author: VEXORA (Clarus-IT)
  category: incident-response
---

# Ransomware response

## Recognise it

Precursors (hours to days before encryption):
- Remote access tools or new remote services on servers (AnyDesk, ScreenConnect, PsExec, new services).
- Credential access: LSASS access, `ntds.dit` copies, Kerberoasting, DCSync replication requests.
- Discovery bursts: `net group`, `nltest`, AdFind, network scanners from a workstation.
- Defence evasion: security tools stopped, Windows Defender exclusions added, event logs cleared.
- Backup sabotage: `vssadmin delete shadows`, `wbadmin delete`, `bcdedit /set recoveryenabled no`.

Impact (encryption phase):
- Mass file modification or renaming on one host or share, new file extensions, ransom notes.
- Many hosts reporting the same process or scheduled task within minutes.

If you only see precursors, say "pre-ransomware activity" and treat it as urgent: this is the last cheap moment to stop it.

## Scope

1. **Patient zero and entry point**: earliest alert per affected host; VPN, RDP, phishing or exploited service.
2. **Spread**: hosts sharing the same account, process hash, scheduled task or source IP.
3. **Privilege**: did a domain admin or other privileged account log on to affected hosts?
4. **Exfiltration**: large outbound transfers or cloud storage uploads before encryption (double extortion).

Give counts and names with evidence ids; mark guesses as hypotheses.

## First-hour priorities (recommend, humans approve)

1. Isolate hosts showing encryption or precursor tooling.
2. Disable the compromised accounts; reset privileged credentials after containment.
3. Block identified C2 and staging infrastructure.
4. Protect backups: confirm they are offline or immutable before anything else touches them.
5. Preserve evidence: memory and disk of patient zero, firewall and VPN logs for the window.

Do not recommend paying, contacting the attacker or wiping hosts; those are management and legal decisions.

## Output

- Phase: precursor / active encryption / post-encryption.
- Affected scope table (asset, role, evidence, first seen).
- Ordered actions, each with expected disruption.
- Gaps that block a confident answer, and which log source would close them.
