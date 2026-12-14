"""Incident response procedures shown with the built-in playbooks.

Human checklists (never executed) for the common incident types, organised in the NIST SP
800-61 phases: detect and triage, scope, contain, eradicate, recover, learn. Written for
VEXORA; the topic list follows the SOCFortress "Playbooks" collection, which is linked as
further reading (its text is not reproduced here).
"""

from __future__ import annotations

from typing import Any

NIST = {
    "title": "NIST SP 800-61 Rev. 3: Incident Response Recommendations",
    "url": "https://csrc.nist.gov/pubs/sp/800/61/r3/final",
}
CISA_PLAYBOOKS = {
    "title": "CISA: Cybersecurity Incident and Vulnerability Response Playbooks",
    "url": "https://www.cisa.gov/resources-tools/resources/"
    "federal-government-cybersecurity-incident-and-vulnerability-response-playbooks",
}
CISA_RANSOMWARE = {
    "title": "CISA #StopRansomware Guide",
    "url": "https://www.cisa.gov/stopransomware/ransomware-guide",
}
SOCFORTRESS = {
    "title": "SOCFortress Playbooks (further reading)",
    "url": "https://github.com/socfortress/Playbooks",
}


def _phase(title: str, within: str | None, *steps: str) -> dict[str, Any]:
    return {"title": title, "within": within, "steps": list(steps)}


LESSONS = _phase(
    "Post-incident review",
    "5 business days",
    "Write the timeline from first malicious activity to recovery, using the alert and "
    "incident history in VEXORA.",
    "Record the root cause and the control that failed or was missing.",
    "Turn each gap into an owned action: detection rule, playbook change, hardening task.",
    "Close the incident with the right resolution and the lessons learned filled in.",
)

MALWARE = [
    _phase(
        "Triage",
        "30 minutes",
        "Confirm the detection: file name, path, hash, parent process and the user it ran as.",
        "Check the hash and any contacted addresses in threat intelligence (this playbook "
        "already gathers it).",
        "Decide whether the file actually executed or was only written or quarantined.",
    ),
    _phase(
        "Scope",
        "2 hours",
        "Search every connected SIEM and EDR for the same hash, file name and destinations.",
        "List the hosts and accounts involved; open the attack graph from the alert.",
        "Look for persistence (services, scheduled tasks, run keys, startup items).",
    ),
    _phase(
        "Contain",
        "4 hours",
        "Approve host containment for every confirmed infected host.",
        "Approve a hash block on all EDRs and a block of confirmed C2 addresses.",
        "Collect a forensic triage package before changing the host further.",
    ),
    _phase(
        "Eradicate",
        None,
        "Remove the malware and its persistence, or reimage the host from a known-good image.",
        "Reset the credentials of accounts used on the host while it was infected.",
        "Patch the vulnerability or close the entry point the malware used.",
    ),
    _phase(
        "Recover",
        None,
        "Release containment only after a clean scan and no new detections for the hash.",
        "Watch the host and its accounts closely for at least 7 days.",
    ),
    LESSONS,
]

ACCOUNT_COMPROMISE = [
    _phase(
        "Triage",
        "15 minutes",
        "Review the sign-in: source IP, country, device, time and the failures before it.",
        "Contact the account owner through a separate channel to confirm or deny the activity.",
        "Treat privileged, service and executive accounts as critical.",
    ),
    _phase(
        "Contain",
        "1 hour",
        "Approve revoking the user's sessions, and disabling the account if misuse is confirmed.",
        "Approve blocking the public source IP when it is not a known VPN or partner egress.",
        "Reset the password and require MFA re-registration from a trusted device.",
    ),
    _phase(
        "Scope",
        "4 hours",
        "List what the account did after the suspicious sign-in: mail rules, forwarding, "
        "file access, admin changes, new MFA methods, OAuth app consents.",
        "Check for the same source IP or device on other accounts.",
        "Look for lateral movement from hosts the account logged into.",
    ),
    _phase(
        "Eradicate and recover",
        None,
        "Remove attacker-created mail rules, forwarding, app consents, keys and MFA methods.",
        "Re-enable the account only after the owner confirms the device is clean.",
        "Notify owners of data the account accessed if disclosure is possible.",
    ),
    LESSONS,
]

DATA_LOSS = [
    _phase(
        "Triage",
        "30 minutes",
        "Identify the source host, the account, the destination and the volume transferred.",
        "Decide whether the destination is sanctioned (corporate cloud, partner) or unknown.",
    ),
    _phase(
        "Contain",
        "2 hours",
        "Approve blocking the destination and containing the source host if the transfer is "
        "ongoing or unexplained.",
        "Suspend the account's access to the affected data stores.",
    ),
    _phase(
        "Assess the data",
        "1 business day",
        "Determine which data left: classification, personal data, credentials, intellectual "
        "property.",
        "Preserve logs and evidence of the transfer for legal follow-up.",
        "Involve legal and the data protection officer: notification duties (for example "
        "under Indonesia's PDP Law or GDPR) can apply within days.",
    ),
    _phase(
        "Eradicate and recover",
        None,
        "Close the channel used (tool, sharing link, cloud app, compromised account).",
        "Rotate credentials or keys that were part of the data.",
        "Request removal from the destination where possible and record the outcome.",
    ),
    LESSONS,
]

PHISHING = [
    _phase(
        "Triage",
        "30 minutes",
        "Get the message: sender, reply-to, subject, links, attachments and the recipients.",
        "Check sender domain, link domains, URLs and attachment hashes in threat intelligence.",
        "Find out who clicked, opened the attachment or entered credentials.",
    ),
    _phase(
        "Contain",
        "1 hour",
        "Remove the message from every mailbox and block the sender and link domains.",
        "Approve blocking malicious IPs and attachment hashes proposed by this playbook.",
        "For users who entered credentials: revoke sessions and reset passwords now.",
        "For users who ran an attachment: follow the malware procedure for their host.",
    ),
    _phase(
        "Scope",
        "4 hours",
        "Search mail and proxy logs for other messages and visits to the same domains.",
        "Check affected accounts for new mail rules, forwarding or MFA changes.",
    ),
    _phase(
        "Recover",
        None,
        "Tell staff what the campaign looks like and how to report it.",
        "Report phishing sites to the hosting provider or brand owner for takedown.",
    ),
    LESSONS,
]

RANSOMWARE = [
    _phase(
        "Triage",
        "15 minutes",
        "Treat any encryption, ransom note or shadow-copy deletion as critical; open a P1 "
        "incident and call the incident lead.",
        "Identify the first affected host and the account that ran the encryptor.",
    ),
    _phase(
        "Contain",
        "1 hour",
        "Approve containment of every host showing encryption or the encryptor's hash.",
        "Block confirmed C2 addresses; disable accounts used by the attacker.",
        "Protect backups: take them offline or confirm they are immutable.",
        "Do not power off encrypted hosts unless instructed: memory can hold the keys.",
    ),
    _phase(
        "Scope",
        "4 hours",
        "Search for the encryptor hash, ransom note name and attacker tools on all endpoints.",
        "Look for the entry point: phishing, exposed remote access, exploited vulnerability.",
        "Check for data theft before encryption (double extortion).",
    ),
    _phase(
        "Eradicate",
        None,
        "Rebuild affected hosts from known-good images; do not trust decrypted systems.",
        "Reset credentials domain-wide if domain admin accounts were used.",
        "Close the entry point before reconnecting anything.",
    ),
    _phase(
        "Recover",
        None,
        "Restore from backups in business priority order and verify data integrity.",
        "Report to the authorities (in Indonesia: BSSN) and inform insurers and legal counsel.",
        "Paying a ransom is a management and legal decision; record it, do not decide it here.",
    ),
    LESSONS,
]

CRITICAL = [
    _phase(
        "Mobilise",
        "15 minutes",
        "Open or escalate a P1 incident and name an incident lead.",
        "Start a dedicated channel and a running log of decisions with timestamps.",
        "Inform management according to the escalation matrix.",
    ),
    _phase(
        "Understand",
        "1 hour",
        "Summarise what is known: affected systems, users, data and business services.",
        "Decide what must be protected first (safety, availability, data, reputation).",
        "Assign owners for scoping, containment, communication and evidence.",
    ),
    _phase(
        "Contain and communicate",
        "4 hours",
        "Approve the containment actions the incident needs; record every approval.",
        "Agree internal and external messages with management and legal before sending.",
        "Check notification duties to regulators, customers and partners.",
    ),
    _phase(
        "Stabilise",
        None,
        "Hold regular status updates until the incident is contained.",
        "Hand over to the incident-type procedure (malware, ransomware, account, data loss).",
    ),
    LESSONS,
]
