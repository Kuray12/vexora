# Syslog ingestion (firewalls and network security devices)

Firewall connectors can import threat alerts in two ways:

| Mode | How | Vendors |
|---|---|---|
| **On: pull from the product API** | The worker queries the device's log API every interval | Palo Alto PAN-OS, Fortinet FortiGate |
| **Syslog: the device sends its logs to VEXORA** | The device forwards syslog to the VEXORA syslog receiver | Palo Alto PAN-OS, Fortinet FortiGate, Huawei USG / HiSecEngine, and any device that sends **CEF or LEEF** (connector *Other firewall / network security (syslog CEF / LEEF)*: Check Point, Sophos, Cisco FTD, SonicWall, Juniper SRX, WatchGuard, F5, Imperva, Forcepoint, …) |

Choose syslog when the API is not reachable from VEXORA, the log API is too slow or
licensed, or the vendor has no alert API (Huawei, most CEF/LEEF devices). Leave the import
**off** if the same alerts already reach VEXORA through your SIEM (they would be duplicated).

## Connection options

Connecting a firewall (Integrations → Network) first asks how VEXORA connects; each option
shows a note with its trade-offs.

| Vendor | Option | Alerts | Response (block / unblock IP) | Credentials in VEXORA |
|---|---|---|---|---|
| FortiGate | REST API | API or syslog | Instant, through the API | API token |
| FortiGate | Syslog + blocklist feed | Syslog | At the next pull of an External Block List (threat feed) | None |
| PAN-OS | XML API | API or syslog | Instant, registered IP + tag (native timeout) | API key |
| PAN-OS | Syslog + blocklist feed | Syslog | At the next pull of an External Dynamic List | None |
| Huawei USG | SSH | Syslog | Instant, firewall blacklist over SSH | SSH account |
| Huawei USG | Syslog only | Syslog | Off by default; feed only if the firmware imports external IP lists | None |
| Other (CEF / LEEF) | Syslog (+ blocklist feed) | Syslog | Off by default; optional feed (Check Point Network Feed, Cisco FMC Security Intelligence, …) | None |

### Blocklist feed

With *Response actions = Blocklist feed*, approved **Block IP** actions go through the normal
pipeline (request, second-person approval, execution, duration and automatic lifting) but are
executed by adding the address to a per-connector list instead of calling the firewall:

1. Save the connector, open it and click **Generate credentials**: feed URL
   (`https://<VEXORA>/api/v1/feeds/<connector id>/blocklist.txt`), username `vexora` and a
   password shown once. Only its SHA-256 is stored; **Replace password** invalidates the old
   one immediately. Generation is audited (`connector.feed_token`).
2. On the firewall, create the external IP list with that URL and HTTP basic authentication
   (or `Authorization: Bearer <password>`), refresh every 1-5 minutes, and use it in deny
   rules for source and destination.
3. The connector page shows the last pull (time, address, count) and the current entries.

Notes:

- **Not instant**: a block takes effect at the firewall's next pull. VEXORA records the pull
  but cannot verify that a policy actually uses the list.
- The feed answers `401` for a wrong password, an unknown or disabled connector, or a
  connector whose response mode is not *feed* (all the same answer). 60 pulls per minute per
  source address; at most 10,000 entries per connector. Credentials are never accepted in the
  URL.
- Protected networks and the internal-address check apply as for API blocking. With
  *Response actions = None* the connector offers no actions.
- The firewall must reach VEXORA's public URL over HTTPS (Admin → General Settings → public
  URL is used to build the feed URL).

## What is imported

Only security events, from the connector's *Import from severity* upward (default **high**):

| Source | Imported | Not imported |
|---|---|---|
| FortiGate (`key=value`) | `type=utm`, subtype `ips`, `virus`, `anomaly` | traffic, event, other UTM subtypes |
| PAN-OS (CSV) | `THREAT` logs (spyware, vulnerability, virus, wildfire-virus, url, …) | TRAFFIC, SYSTEM, CONFIG, … |
| Huawei USG | `%%01IPS/4/DETECT`, `%%01AV/4/VIRUS` | other modules |
| CEF / LEEF | every CEF/LEEF event at or above the severity (CEF 0–10: 9–10 critical, 7–8 high, 4–6 medium) | non-CEF/LEEF messages |

Severity filtering happens in the receiver, before anything is stored, so a device sending
traffic logs does not fill the database. FortiGate and PAN-OS syslog events get the **same
event ids** as the API import, so switching between modes does not duplicate alerts.

## Set up

1. **Start the receiver once per installation** (opt-in, it opens network ports):

   ```
   docker compose --profile syslog up -d syslog
   ```

   It listens on **UDP and TCP 514** on the host (`VEXORA_SYSLOG_PORT`, `VEXORA_SYSLOG_BIND`
   to change them; inside the container 5514, as a non-root user). TCP accepts RFC 6587
   octet counting and newline framing. For **TLS (RFC 5425)**, mount a certificate and key and
   add `--tls 6514 --tls-cert … --tls-key …` (optionally `--tls-ca …` to require client
   certificates); publish port 6514.
   Kubernetes: `syslog.enabled: true` in the Helm values (LoadBalancer Service with
   `externalTrafficPolicy: Local`).
2. **Connector:** create or edit the firewall connector, set *Import alerts into VEXORA* to
   **Syslog** and list the device addresses under **Syslog senders** (IPs or a CIDR of at most
   /16; messages from any other address are dropped). Enable the connector.
3. **Device:** forward the logs to the VEXORA host:
   - FortiGate: `config log syslogd setting` → `set status enable`, `set server <VEXORA>`,
     `set format default` (or `cef` with the generic connector).
   - PAN-OS: Device → Server Profiles → Syslog (BSD or IETF format), then a log forwarding
     profile for **Threat** logs on the security rules.
   - Huawei USG: `info-center loghost <VEXORA>` with the IPS and AV module logs enabled.
   - Others: the vendor's CEF or LEEF syslog export.
4. **Check:** the connector's *Test connection* shows whether the receiver is running and
   when the last message from the senders arrived. Imported alerts appear under the connector
   after the next import (the connector interval; 60–300 s is a good value).

The **source address must reach the receiver unchanged**. With Docker's default port
publishing it does; behind a load balancer or NAT that rewrites the source, use TLS from a
dedicated relay with its own sender address, or run the receiver with host networking.

## Security and limits

- Syslog has no authentication; the sender address assigns a message to a connector, and the
  most specific sender network wins when ranges overlap. TCP connections from unknown
  addresses are closed immediately. Prefer TLS with client certificates on untrusted networks.
- **UDP source addresses can be forged.** A UDP datagram is attributed to a connector only by
  its source address, and the device identifier inside the message (FortiGate `devid`, PAN-OS
  serial, hostname) is stored but not compared with the connector. Anyone who can send a
  datagram with a forged, allowlisted source address can therefore inject fake threat alerts
  for that firewall (they reach triage and AI analysis; response actions still need four-eyes
  approval). Before you use UDP, make sure forged sources cannot reach the receiver:
  - Use **TCP**, or better **TLS** (`--tls 6514`), where the sender address is bound to a
    completed handshake, and set the connector's **Syslog transport** to *TCP or TLS only*
    (the default for new connectors) or *TLS only*: the receiver then drops anything that
    arrives for that connector over UDP (counted as `wrong_transport`). To turn UDP off, run the receiver with `--udp 0` and publish only
    the TCP/TLS ports (Helm: `syslog.udp: false`). The shipped compose and Helm commands
    enable UDP 5514 by default.
  - Otherwise, keep UDP only on a **management network** where source-address validation
    (uRPF / anti-spoofing ACLs at its edge) drops packets that claim a firewall's address,
    and do not publish the port on all interfaces (`VEXORA_SYSLOG_BIND` = the management
    address instead of `0.0.0.0`).
  - The source address must be the device's own address. If Docker's userland proxy,
    rootless Docker, Docker Desktop or a Kubernetes Service without
    `externalTrafficPolicy: Local` rewrites it, every sender shares one address. Allowlisting
    that address would accept any host.
  - A TLS client CA (`--tls-ca`) proves that the sender has a certificate from that CA; it is
    not bound to a specific connector. Use a CA that issues certificates only to the devices.
- Parsers never execute or interpret content; malformed messages are counted and dropped.
- Limits: 64 KiB per message, 2,000 messages per second per sender, 256 TCP connections,
  10 minutes TCP idle time, 200,000 pending events per connector until the next import.
- The receiver has no Docker access, no capabilities, a read-only file system and only the
  database connection. Pending events are stored in `syslog_messages` and deleted in the same
  transaction that creates the alerts, so a failed import is retried without loss or duplicates.
- Counters (received, accepted, unknown sender, not a security event, below severity, rate
  limited, queue full, oversize) and the last message per sender are kept in
  `system_settings` (`syslog_receiver`), updated every 15 s. A receiver without a heartbeat for
  90 s makes the syslog connectors' imports fail with a clear error (health degraded).

## Validation status

The parsers follow the vendors' documented syslog formats (FortiOS log reference, PAN-OS
syslog field descriptions, Huawei USG log reference, ArcSight CEF and IBM LEEF
specifications) and are tested with sample messages built from them. The blocklist feed is
tested end to end against the API (approval, pull, rotation, expiry), not yet with a real
firewall pulling it. They have **not yet been
validated against live devices**; field names can differ by firmware version.
