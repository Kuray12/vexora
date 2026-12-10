---
name: windows-event-analysis
description: Read Windows Security, Sysmon and PowerShell events in alerts to reconstruct what happened on a host - logons, process chains, persistence, credential access and lateral movement - and separate admin routine from attacker behaviour.
license: Proprietary (Clarus-IT)
metadata:
  version: "1.0.0"
  author: VEXORA (Clarus-IT)
  category: endpoint
---

# Windows event analysis

## Key event IDs

| Source | ID | Meaning |
|---|---|---|
| Security | 4624 / 4625 | Logon success / failure. Logon type 2 interactive, 3 network, 10 RDP |
| Security | 4648 | Logon with explicit credentials (runas, lateral movement tools) |
| Security | 4672 | Special privileges assigned (admin logon) |
| Security | 4688 | Process created (with command line when enabled) |
| Security | 4697 / 7045 (System) | Service installed |
| Security | 4698 | Scheduled task created |
| Security | 4720 / 4728 / 4732 | User created / added to a privileged group |
| Security | 4769 | Kerberos service ticket (RC4 encryption: possible Kerberoasting) |
| Security | 1102 | Audit log cleared |
| Sysmon | 1 | Process create with hashes and parent |
| Sysmon | 3 | Network connection |
| Sysmon | 10 | Process access (LSASS access: credential theft) |
| Sysmon | 11 / 13 | File create / registry value set (persistence) |
| PowerShell | 4104 | Script block logged |

## Suspicious process chains

- Office or browser spawning `cmd.exe`, `powershell.exe`, `wscript.exe`, `mshta.exe`, `rundll32.exe`.
- `powershell.exe` with `-enc`, `-nop -w hidden`, `IEX`, `DownloadString`, `FromBase64String`.
- `rundll32` or `regsvr32` loading from user-writable paths (`AppData`, `Temp`, `ProgramData`).
- `wmic`, `psexec`, `winrs` with a remote target: lateral movement.
- `vssadmin delete shadows`, `wevtutil cl`: defence evasion or ransomware precursor.

## Separate routine from attack

Routine: software deployment tools, EDR, backup agents, IT admins from their admin workstation during working hours, signed binaries from `Program Files`.
Attack: the same tools from an unusual parent, user, path or hour; unsigned binaries in temp folders; activity right after a suspicious logon.

## Build the story

1. Initial access: first unusual logon or process on the host.
2. Execution and persistence: what was started and what was set to survive reboot.
3. Credential access and privilege: LSASS access, new admin logons, group changes.
4. Lateral movement: explicit credentials, remote services, RDP to other hosts.
5. Impact: encryption, deletion, exfiltration.

## Output

A time-ordered list of events with evidence ids, a verdict (benign admin activity / suspicious / malicious), the ATT&CK techniques that apply, and the next queries or containment steps.
