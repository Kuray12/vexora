"""Blocklist feed: firewalls pull the IPs VEXORA blocks, so VEXORA needs no firewall credentials.

The firewall polls ``GET /api/v1/feeds/{connector_id}/blocklist.txt`` (HTTP Basic or Bearer)
every few minutes and denies the listed addresses in a policy that uses the feed: PAN-OS
External Dynamic List, FortiGate External Block List, Check Point Network Feed, Cisco FMC
Security Intelligence, Sophos / Juniper third-party feeds, …

Blocking is therefore **not instant**: it takes effect at the firewall's next pull. Approved
actions still go through the normal response pipeline (request, second-person approval,
execution, expiry and reversal); executing one adds or removes a feed entry.

Modules:
    models      database tables (entries, credentials and pull statistics)
    repository  data access shared by the adapter and the API
    auth        feed credentials carried in the Authorization header
    adapter     response adapter used by syslog-connected firewall connectors
    router      the feed itself and its management endpoints
"""
