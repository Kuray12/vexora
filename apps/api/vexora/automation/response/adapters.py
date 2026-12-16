"""EDR / XDR and network-security adapters for approved response actions.

Every adapter separates *planning* from *execution*:

* ``plan()`` resolves the target with read-only calls (e.g. host name → device ID) and
  returns the exact requests it would send (no secrets). The plan is what the approver
  sees and what the approval is bound to (SHA-256).
* ``execute(plan)`` sends exactly those requests. The service re-plans just before
  executing and refuses when the plan changed since approval.
"""

from __future__ import annotations

import asyncio
import fnmatch
import hashlib
import json
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import quote

import httpx

from vexora.automation.response import ingest as ig
from vexora.automation.response.capabilities import HASH_LEN
from vexora.integrations.connectors.base import CheckResult, ConnectorError, TestResult
from vexora.integrations.connectors.common import HttpAdapterBase


@dataclass
class Plan:
    summary: str
    calls: list[dict[str, Any]]
    resolved: dict[str, Any] = field(default_factory=dict)
    reversible: bool = True
    native_expiry: bool = False  # the device lifts the block itself (duration sent to it)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)

    def digest(self, binding: dict[str, Any] | None = None) -> str:
        """SHA-256 of the exact requests, optionally bound to the connector endpoint.

        ``binding`` (see ``service.endpoint_binding``) carries the connector id, its settings
        and the credential version, so an approval does not survive an endpoint change or a
        credential rotation.
        """
        doc: dict[str, Any] = {"calls": self.calls, "resolved": self.resolved}
        if binding is not None:
            doc["endpoint"] = binding
        body = json.dumps(doc, sort_keys=True, default=str)
        return hashlib.sha256(body.encode()).hexdigest()


def _short(r: httpx.Response) -> str:
    text = r.text[:400]
    return f"HTTP {r.status_code}: {text}" if text else f"HTTP {r.status_code}"


class ResponseAdapter(HttpAdapterBase):
    vendor = ""
    product = ""
    CAPABILITIES: tuple[str, ...] = ()

    def __init__(
        self,
        *,
        min_severity: str = "medium",
        log_timezone: str = "UTC",
        log_device: str = "disk",
        **kw: Any,
    ) -> None:
        self.min_severity, self.log_timezone, self.log_device = (
            min_severity,
            log_timezone,
            log_device,
        )
        super().__init__(**kw)

    async def plan(self, capability: str, target: str, params: dict[str, Any]) -> Plan:
        raise NotImplementedError

    async def _auth_headers(self) -> dict[str, str]:
        return {}

    async def _send(self, call: dict[str, Any]) -> httpx.Response:
        kw: dict[str, Any] = {"headers": await self._auth_headers()}
        if call.get("params"):
            kw["params"] = call["params"]
        if call.get("json") is not None:
            kw["json"] = call["json"]
        if call.get("form") is not None:
            kw["data"] = call["form"]
        return await self.request(call["method"], call["path"], **kw)

    async def execute(self, plan: Plan) -> dict[str, Any]:
        out = []
        for call in plan.calls:
            r = await self._send(call)
            if not self._acceptable(call, r):
                raise ConnectorError(f"{call['method']} {call['path']} failed: {_short(r)}")
            out.append(
                {
                    "call": f"{call['method']} {call['path']}",
                    "status": r.status_code,
                    "response": self._result_of(r),
                }
            )
        return {"responses": out}

    def _acceptable(self, call: dict[str, Any], r: httpx.Response) -> bool:
        return 200 <= r.status_code < 300 or r.status_code in set(call.get("accept") or [])

    def _result_of(self, r: httpx.Response) -> Any:
        try:
            body = r.json()
        except ValueError:
            return r.text[:500]
        text = json.dumps(body, default=str)
        return body if len(text) <= 2000 else text[:2000]

    async def _json(self, method: str, path: str, **kw: Any) -> Any:
        headers = {**(await self._auth_headers()), **kw.pop("headers", {})}
        r = await self.request(method, path, headers=headers, **kw)
        if r.status_code >= 300:
            raise ConnectorError(f"{method} {path}: {self.error(r)}")
        return r.json()

    def unsupported(self, capability: str) -> ConnectorError:
        return ConnectorError(f"{self.vendor} does not support {capability}")


# --------------------------------------------------------------------------- #
# CrowdStrike Falcon
# --------------------------------------------------------------------------- #


class CrowdStrikeFalcon(ig.CrowdStrikeAlerts, ResponseAdapter):
    """OAuth2 client credentials; Hosts (read/write) and IOC Management (read/write) scopes."""

    vendor, product = "crowdstrike", "falcon"
    CAPABILITIES = ("edr.contain_host", "edr.release_host", "edr.block_hash", "edr.unblock_hash")

    def __init__(self, *, base_url: str, client_id: str, client_secret: str, **kw: Any) -> None:
        super().__init__(url=base_url, **kw)
        self._cid, self._secret = client_id, client_secret
        self._token: str | None = None

    async def _auth_headers(self) -> dict[str, str]:
        if not self._token:
            r = await self.request(
                "POST",
                "/oauth2/token",
                data={"client_id": self._cid, "client_secret": self._secret},
            )
            if r.status_code not in (200, 201):
                raise ConnectorError(f"CrowdStrike authentication failed: {self.error(r)}")
            self._token = r.json()["access_token"]
        return {"Authorization": f"Bearer {self._token}"}

    async def test_connection(self) -> TestResult:
        checks: list[CheckResult] = []
        try:
            await self._auth_headers()
            checks.append(CheckResult("auth", "API client accepted", True, "OAuth2 token issued"))
            checks.append(self.transport_check())
            await self._json("GET", "/devices/queries/devices/v1", params={"limit": 1})
            checks.append(CheckResult("hosts", "Hosts read", True, "device query allowed"))
            await self._json("GET", "/iocs/queries/indicators/v1", params={"limit": 1})
            checks.append(
                CheckResult("iocs", "IOC Management read", True, "indicator query allowed")
            )
        except ConnectorError as exc:
            checks.append(CheckResult("auth", "API access", False, str(exc)[:400]))
            return TestResult(False, checks)
        return TestResult(True, checks)

    async def _device(self, host: str) -> str:
        data = await self._json(
            "GET",
            "/devices/queries/devices/v1",
            params={"filter": f"hostname:'{host}'", "limit": 5},
        )
        ids = data.get("resources") or []
        if not ids:
            raise ConnectorError(f"no Falcon host named '{host}'")
        if len(ids) > 1:
            raise ConnectorError(f"{len(ids)} Falcon hosts are named '{host}'; refusing to guess")
        return str(ids[0])

    async def plan(self, capability: str, target: str, params: dict[str, Any]) -> Plan:
        if capability in ("edr.contain_host", "edr.release_host"):
            dev = await self._device(target)
            action = "contain" if capability == "edr.contain_host" else "lift_containment"
            return Plan(
                f"Falcon: {action.replace('_', ' ')} host {target} (device {dev})",
                [
                    {
                        "method": "POST",
                        "path": "/devices/entities/devices-actions/v2",
                        "params": {"action_name": action},
                        "json": {"ids": [dev]},
                    }
                ],
                {"device_id": dev},
            )
        if capability in ("edr.block_hash", "edr.unblock_hash"):
            kind = HASH_LEN[len(target)]
            if kind not in ("sha256", "md5"):
                raise ConnectorError("Falcon custom IOCs accept SHA-256 or MD5 hashes")
            if capability == "edr.block_hash":
                ind = {
                    "type": kind,
                    "value": target,
                    "action": "prevent",
                    "platforms": ["windows", "mac", "linux"],
                    "severity": "high",
                    "applied_globally": True,
                    "description": "Blocked by VEXORA approved response action",
                }
                return Plan(
                    f"Falcon: prevent execution of {kind} {target} on all hosts",
                    [
                        {
                            "method": "POST",
                            "path": "/iocs/entities/indicators/v1",
                            "json": {"indicators": [ind]},
                        }
                    ],
                )
            data = await self._json(
                "GET",
                "/iocs/queries/indicators/v1",
                params={"filter": f"type:'{kind}'+value:'{target}'"},
            )
            ids = data.get("resources") or []
            if not ids:
                raise ConnectorError(f"{target} is not on the Falcon IOC list")
            return Plan(
                f"Falcon: remove IOC {target}",
                [
                    {
                        "method": "DELETE",
                        "path": "/iocs/entities/indicators/v1",
                        "params": {"ids": ",".join(ids)},
                    }
                ],
                {"ioc_ids": ids},
            )
        raise self.unsupported(capability)


# --------------------------------------------------------------------------- #
# SentinelOne
# --------------------------------------------------------------------------- #


class SentinelOne(ig.SentinelOneThreats, ResponseAdapter):
    """API token of a service user (Site or Account scope)."""

    vendor, product = "sentinelone", "singularity"
    CAPABILITIES = ("edr.contain_host", "edr.release_host", "edr.block_hash", "edr.unblock_hash")
    API = "/web/api/v2.1"

    def __init__(self, *, url: str, api_token: str, site_id: str | None, **kw: Any) -> None:
        super().__init__(url=url, **kw)
        self._token, self.site_id = api_token, site_id

    async def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"ApiToken {self._token}"}

    async def test_connection(self) -> TestResult:
        checks: list[CheckResult] = []
        r = await self.open_check(
            checks, f"{self.API}/agents", params={"limit": 1}, headers=await self._auth_headers()
        )
        if r is None:
            return TestResult(False, checks)
        ok = r.status_code == 200
        checks.append(
            CheckResult(
                "auth", "API token accepted", ok, "agents readable" if ok else self.error(r)
            )
        )
        return TestResult(ok, checks)

    async def _agent(self, host: str) -> str:
        params: dict[str, Any] = {"computerName": host, "limit": 5}
        if self.site_id:
            params["siteIds"] = self.site_id
        data = (await self._json("GET", f"{self.API}/agents", params=params)).get("data") or []
        if not data:
            raise ConnectorError(f"no SentinelOne agent named '{host}'")
        if len(data) > 1:
            raise ConnectorError(
                f"{len(data)} SentinelOne agents are named '{host}'; refusing to guess"
            )
        return str(data[0]["id"])

    def _scope(self) -> dict[str, Any]:
        return {"siteIds": [self.site_id]} if self.site_id else {"tenant": True}

    async def plan(self, capability: str, target: str, params: dict[str, Any]) -> Plan:
        if capability in ("edr.contain_host", "edr.release_host"):
            agent = await self._agent(target)
            act = "disconnect" if capability == "edr.contain_host" else "connect"
            return Plan(
                f"SentinelOne: {act} agent {target} ({agent}) from the network",
                [
                    {
                        "method": "POST",
                        "path": f"{self.API}/agents/actions/{act}",
                        "json": {"filter": {"ids": [agent]}},
                    }
                ],
                {"agent_id": agent},
            )
        if capability in ("edr.block_hash", "edr.unblock_hash"):
            if HASH_LEN[len(target)] != "sha1":
                raise ConnectorError("the SentinelOne blocklist takes SHA-1 hashes")
            if capability == "edr.block_hash":
                calls = [
                    {
                        "method": "POST",
                        "path": f"{self.API}/restrictions",
                        "json": {
                            "data": {
                                "type": "black_hash",
                                "value": target,
                                "osType": os_,
                                "description": "Blocked by VEXORA approved response action",
                            },
                            "filter": self._scope(),
                        },
                    }
                    for os_ in ("windows", "macos", "linux")
                ]
                return Plan(f"SentinelOne: add SHA-1 {target} to the blocklist (all OS)", calls)
            found = (
                await self._json(
                    "GET",
                    f"{self.API}/restrictions",
                    params={"type": "black_hash", "value": target},
                )
            ).get("data") or []
            ids = sorted(str(x["id"]) for x in found)
            if not ids:
                raise ConnectorError(f"{target} is not on the SentinelOne blocklist")
            return Plan(
                f"SentinelOne: remove {target} from the blocklist",
                [
                    {
                        "method": "DELETE",
                        "path": f"{self.API}/restrictions",
                        "json": {"data": {"type": "black_hash", "ids": ids}},
                    }
                ],
                {"ids": ids},
            )
        raise self.unsupported(capability)


# --------------------------------------------------------------------------- #
# Trellix ePolicy Orchestrator (quarantine by tag)
# --------------------------------------------------------------------------- #


class TrellixEPO(ig.TrellixEvents, ResponseAdapter):
    """ePO Web API. Containment applies a tag your quarantine policy is assigned to."""

    vendor, product = "trellix", "epo"
    CAPABILITIES = ("edr.contain_host", "edr.release_host")

    def __init__(self, *, username: str, password: str, quarantine_tag: str, **kw: Any) -> None:
        super().__init__(auth=(username, password), **kw)
        self.tag = quarantine_tag

    @staticmethod
    def _parse(r: httpx.Response) -> Any:
        text = r.text.strip()
        if r.status_code >= 300 or not text.startswith("OK:"):
            raise ConnectorError(f"ePO: {text[:300] or r.status_code}")
        body = text[3:].strip()
        try:
            return json.loads(body) if body else None
        except ValueError:
            return body

    async def _cmd(self, cmd: str, **params: str) -> Any:
        return self._parse(
            await self.request("GET", f"/remote/{cmd}", params={":output": "json", **params})
        )

    async def _send(self, call: dict[str, Any]) -> httpx.Response:
        r = await super()._send(call)
        self._parse(r)  # ePO answers HTTP 200 with "Error …" on failure
        return r

    async def test_connection(self) -> TestResult:
        checks: list[CheckResult] = []
        r = await self.open_check(checks, "/remote/core.help", params={":output": "json"})
        if r is None:
            return TestResult(False, checks)
        try:
            self._parse(r)
            checks.append(
                CheckResult("auth", "ePO credentials accepted", True, "Web API reachable")
            )
            tags = await self._cmd("system.findTag", searchText=self.tag)
            names = {str(t.get("tagName")) for t in tags or [] if isinstance(t, dict)}
            ok = self.tag in names
            checks.append(
                CheckResult(
                    "tag",
                    f"Quarantine tag '{self.tag}' exists",
                    ok,
                    "found"
                    if ok
                    else "create the tag in ePO and assign your quarantine policy to it",
                )
            )
        except ConnectorError as exc:
            checks.append(CheckResult("auth", "ePO credentials accepted", False, str(exc)[:400]))
            return TestResult(False, checks)
        return TestResult(all(c.ok for c in checks), checks)

    async def plan(self, capability: str, target: str, params: dict[str, Any]) -> Plan:
        if capability not in self.CAPABILITIES:
            raise self.unsupported(capability)
        systems = await self._cmd("system.find", searchText=target) or []
        names = [
            s
            for s in systems
            if isinstance(s, dict)
            and str(s.get("EPOComputerProperties.ComputerName", "")).lower() == target.lower()
        ]
        if len(names) != 1:
            raise ConnectorError(f"{len(names)} ePO systems are named '{target}' (need exactly 1)")
        cmd = "system.applyTag" if capability == "edr.contain_host" else "system.clearTag"
        return Plan(
            f"ePO: {'apply' if cmd.endswith('applyTag') else 'clear'} tag '{self.tag}' on "
            f"{target}, then wake up its agent so the policy applies",
            [
                {
                    "method": "GET",
                    "path": f"/remote/{cmd}",
                    "params": {":output": "json", "names": target, "tagName": self.tag},
                },
                {
                    "method": "GET",
                    "path": "/remote/system.wakeupAgent",
                    "params": {":output": "json", "names": target},
                },
            ],
            {"system": target},
        )


# --------------------------------------------------------------------------- #
# Acronis Cyber Protect Cloud (EDR / MDR API)
# --------------------------------------------------------------------------- #


class AcronisEDR(ig.AcronisIncidents, ResponseAdapter):
    vendor, product = "acronis", "cyber-protect"
    CAPABILITIES = ("edr.isolate_incident_workload",)

    def __init__(
        self, *, url: str, customer_id: str, client_id: str, client_secret: str, **kw: Any
    ) -> None:
        super().__init__(url=url, **kw)
        self.customer_id = customer_id
        self._basic = httpx.BasicAuth(client_id, client_secret)
        self._token: str | None = None

    async def _auth_headers(self) -> dict[str, str]:
        if not self._token:
            r = await self.request(
                "POST",
                "/api/2/idp/token",
                data={"grant_type": "client_credentials"},
                auth=self._basic,
            )
            if r.status_code != 200:
                raise ConnectorError(f"Acronis authentication failed: {self.error(r)}")
            self._token = r.json()["access_token"]
        return {"Authorization": f"Bearer {self._token}"}

    async def test_connection(self) -> TestResult:
        checks: list[CheckResult] = []
        try:
            await self._auth_headers()
            checks.append(CheckResult("auth", "API client accepted", True, "token issued"))
            checks.append(self.transport_check())
            await self._json(
                "GET", "/api/mdr/v1/incidents", params={"customer_id": self.customer_id}
            )
            checks.append(CheckResult("edr", "EDR incidents readable", True, "customer reachable"))
        except ConnectorError as exc:
            checks.append(CheckResult("auth", "API access", False, str(exc)[:400]))
            return TestResult(False, checks)
        return TestResult(True, checks)

    async def plan(self, capability: str, target: str, params: dict[str, Any]) -> Plan:
        if capability != "edr.isolate_incident_workload":
            raise self.unsupported(capability)
        inc = await self._json(
            "GET",
            f"/api/mdr/v1/incidents/{quote(target, safe='')}",
            params={"customer_id": self.customer_id, "with_response_actions": "true"},
        )
        actions = json.dumps(inc.get("response_actions") or [])
        if "WORKLOAD_ISOLATE" not in actions:
            raise ConnectorError("Acronis does not offer workload isolation for this incident")
        return Plan(
            f"Acronis: isolate the workload of incident {target}",
            [
                {
                    "method": "POST",
                    "path": f"/api/mdr/v1/incidents/{quote(target, safe='')}/response_action",
                    "params": {
                        "customer_id": self.customer_id,
                        "action": "WORKLOAD_ISOLATE",
                        "comment": "VEXORA approved response action",
                    },
                }
            ],
            {"incident_id": target},
            reversible=False,  # reconnecting is done in the Acronis console
        )


# --------------------------------------------------------------------------- #
# Wazuh active response (manager API)
# --------------------------------------------------------------------------- #


class WazuhActiveResponse(ResponseAdapter):
    vendor = "wazuh"
    CAPABILITIES = ("network.block_ip",)

    def __init__(self, *, username: str, password: str, agents_list: str, **kw: Any) -> None:
        super().__init__(**kw)
        self._basic = httpx.BasicAuth(username, password)
        self.agents = agents_list
        self._token: str | None = None

    async def _auth_headers(self) -> dict[str, str]:
        if not self._token:
            r = await self.request("POST", "/security/user/authenticate", auth=self._basic)
            if r.status_code != 200:
                raise ConnectorError(f"Wazuh API authentication failed: {self.error(r)}")
            self._token = r.json()["data"]["token"]
        return {"Authorization": f"Bearer {self._token}"}

    async def test_connection(self) -> TestResult:
        checks: list[CheckResult] = []
        r = await self.open_check(checks, "/", label="Wazuh API reachable")
        if r is None:
            return TestResult(False, checks)
        try:
            await self._auth_headers()
            checks.append(CheckResult("auth", "API user accepted", True, "JWT issued"))
            params = {"limit": 500, "select": "id,name,status"}
            if self.agents != "all":
                params["agents_list"] = self.agents
            data = await self._json("GET", "/agents", params=params)
            n = int(((data.get("data") or {}).get("total_affected_items")) or 0)
            checks.append(
                CheckResult(
                    "agents",
                    "Enforcing agents found",
                    n > 0,
                    f"{n} agent(s)" if n else "no matching agent",
                )
            )
        except ConnectorError as exc:
            checks.append(CheckResult("auth", "API user accepted", False, str(exc)[:400]))
            return TestResult(False, checks)
        return TestResult(all(c.ok for c in checks), checks)

    async def plan(self, capability: str, target: str, params: dict[str, Any]) -> Plan:
        if capability != "network.block_ip":
            raise self.unsupported(capability)
        q = {} if self.agents == "all" else {"agents_list": self.agents}
        return Plan(
            f"Wazuh: run firewall-drop for {target} on agents {self.agents}",
            [
                {
                    "method": "PUT",
                    "path": "/active-response",
                    "params": q,
                    "json": {"command": "!firewall-drop", "alert": {"data": {"srcip": target}}},
                }
            ],
            reversible=False,  # the API cannot send the 'delete' half of firewall-drop
        )


# --------------------------------------------------------------------------- #
# Palo Alto Networks PAN-OS (dynamic address group by tag)
# --------------------------------------------------------------------------- #


class PaloAltoPanOS(ig.PanOSThreatLogs, ResponseAdapter):
    vendor, product = "paloalto", "pan-os"
    CAPABILITIES = ("network.block_ip", "network.unblock_ip")

    def __init__(self, *, api_key: str, tag: str, vsys: str | None, **kw: Any) -> None:
        super().__init__(**kw)
        self._key, self.tag, self.vsys = api_key, tag, vsys

    async def _auth_headers(self) -> dict[str, str]:
        return {"X-PAN-KEY": self._key}

    @staticmethod
    def _xml(r: httpx.Response) -> ET.Element:
        try:
            root = ET.fromstring(r.text)  # noqa: S314
        except ET.ParseError as exc:
            raise ConnectorError(f"PAN-OS: unexpected answer (HTTP {r.status_code})") from exc
        if root.get("status") != "success":
            msg = " ".join(t.strip() for t in root.itertext() if t.strip())[:300]
            raise ConnectorError(f"PAN-OS: {msg or 'request failed'}")
        return root

    async def _send(self, call: dict[str, Any]) -> httpx.Response:
        r = await super()._send(call)
        self._xml(r)
        return r

    async def test_connection(self) -> TestResult:
        checks: list[CheckResult] = []
        r = await self.open_check(
            checks,
            "/api/",
            params={"type": "op", "cmd": "<show><system><info></info></system></show>"},
            headers=await self._auth_headers(),
        )
        if r is None:
            return TestResult(False, checks)
        try:
            root = self._xml(r)
        except ConnectorError as exc:
            checks.append(CheckResult("auth", "API key accepted", False, str(exc)))
            return TestResult(False, checks)
        ver = root.findtext(".//sw-version") or "?"
        checks.append(CheckResult("auth", "API key accepted", True, f"PAN-OS {ver}"))
        return TestResult(True, checks, version=ver)

    async def plan(self, capability: str, target: str, params: dict[str, Any]) -> Plan:
        if capability not in self.CAPABILITIES:
            raise self.unsupported(capability)
        if capability == "network.block_ip":
            minutes = params.get("duration_minutes")
            timeout = f' timeout="{int(minutes) * 60}"' if minutes else ""
            body = (
                f'<register><entry ip="{target}"><tag><member{timeout}>{self.tag}</member>'
                "</tag></entry></register>"
            )
            summary = f"PAN-OS: tag {target} with '{self.tag}' (dynamic address group, blocked)"
        else:
            body = (
                f'<unregister><entry ip="{target}"><tag><member>{self.tag}</member></tag>'
                "</entry></unregister>"
            )
            summary = f"PAN-OS: remove tag '{self.tag}' from {target}"
        cmd = (
            f"<uid-message><version>2.0</version><type>update</type><payload>{body}</payload>"
            "</uid-message>"
        )
        form = {"type": "user-id", "cmd": cmd, **({"vsys": self.vsys} if self.vsys else {})}
        return Plan(
            summary,
            [{"method": "POST", "path": "/api/", "form": form}],
            native_expiry=bool(params.get("duration_minutes")),
        )


# --------------------------------------------------------------------------- #
# Fortinet FortiGate (address object in a block group)
# --------------------------------------------------------------------------- #


class FortiGate(ig.FortiGateUtmLogs, ResponseAdapter):
    vendor, product = "fortinet", "fortigate"
    CAPABILITIES = ("network.block_ip", "network.unblock_ip")

    def __init__(self, *, api_token: str, address_group: str, vdom: str, **kw: Any) -> None:
        super().__init__(**kw)
        self._token, self.group, self.vdom = api_token, address_group, vdom

    async def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._token}"}

    def _acceptable(self, call: dict[str, Any], r: httpx.Response) -> bool:
        if super()._acceptable(call, r):
            return True
        if call.get("exists_ok"):  # FortiOS: error -5 = entry already exists
            try:
                return r.json().get("error") == -5
            except ValueError:
                return False
        return False

    async def test_connection(self) -> TestResult:
        checks: list[CheckResult] = []
        r = await self.open_check(
            checks, "/api/v2/monitor/system/status", headers=await self._auth_headers()
        )
        if r is None:
            return TestResult(False, checks)
        if r.status_code != 200:
            checks.append(CheckResult("auth", "API token accepted", False, self.error(r)))
            return TestResult(False, checks)
        ver = str(r.json().get("version") or "?")
        checks.append(CheckResult("auth", "API token accepted", True, f"FortiOS {ver}"))
        g = await self.request(
            "GET",
            f"/api/v2/cmdb/firewall/addrgrp/{quote(self.group, safe='')}",
            params={"vdom": self.vdom},
            headers=await self._auth_headers(),
        )
        ok = g.status_code == 200
        checks.append(
            CheckResult(
                "group",
                f"Address group '{self.group}' exists",
                ok,
                "found" if ok else "create it and use it in a deny policy",
            )
        )
        return TestResult(ok, checks, version=ver)

    async def plan(self, capability: str, target: str, params: dict[str, Any]) -> Plan:
        if capability not in self.CAPABILITIES:
            raise self.unsupported(capability)
        if ":" in target:
            raise ConnectorError("IPv6 blocking is not supported for FortiGate yet")
        name = f"vexora-{target}"
        grp = quote(self.group, safe="")
        q = {"vdom": self.vdom}
        if capability == "network.block_ip":
            return Plan(
                f"FortiGate: create address {name} and add it to '{self.group}'",
                [
                    {
                        "method": "POST",
                        "path": "/api/v2/cmdb/firewall/address",
                        "params": q,
                        "json": {
                            "name": name,
                            "subnet": f"{target} 255.255.255.255",
                            "comment": "VEXORA approved response action",
                        },
                        "exists_ok": True,
                    },
                    {
                        "method": "POST",
                        "path": f"/api/v2/cmdb/firewall/addrgrp/{grp}/member",
                        "params": q,
                        "json": {"name": name},
                        "exists_ok": True,
                    },
                ],
            )
        return Plan(
            f"FortiGate: remove {name} from '{self.group}' and delete it",
            [
                {
                    "method": "DELETE",
                    "path": f"/api/v2/cmdb/firewall/addrgrp/{grp}/member/{name}",
                    "params": q,
                    "accept": [404],
                },
                {
                    "method": "DELETE",
                    "path": f"/api/v2/cmdb/firewall/address/{name}",
                    "params": q,
                    "accept": [404],
                },
            ],
        )


# --------------------------------------------------------------------------- #
# Huawei USG / HiSecEngine (SSH CLI, pinned host key)
# --------------------------------------------------------------------------- #


class HuaweiUSG:
    vendor = "huawei"
    CAPABILITIES = ("network.block_ip", "network.unblock_ip")

    def __init__(
        self,
        *,
        host: str,
        port: int,
        username: str,
        password: str,
        host_key: str | None,
        block_command: str,
        unblock_command: str,
        runner: Any = None,
    ) -> None:
        self.host, self.port = host, port
        self._user, self._password = username, password
        self.host_key = host_key
        self.block_command, self.unblock_command = block_command, unblock_command
        self._runner = runner  # tests: async (commands) -> output

    async def aclose(self) -> None:
        return None

    async def _run(self, commands: list[str]) -> str:
        if self._runner is not None:
            return str(await self._runner(commands))
        import asyncssh

        if not self.host_key:
            raise ConnectorError("no pinned SSH host key; re-create the connector")
        key = asyncssh.import_public_key(self.host_key)
        try:
            async with asyncssh.connect(
                self.host,
                port=self.port,
                username=self._user,
                password=self._password,
                known_hosts=([key], [], []),
                connect_timeout=15,
            ) as conn:
                proc = await conn.create_process(term_type="vt100")
                proc.stdin.write("\n".join(["screen-length 0 temporary", *commands, "quit"]) + "\n")
                proc.stdin.write_eof()
                try:
                    out = await asyncio.wait_for(proc.stdout.read(), 30)
                finally:
                    proc.close()
        except (OSError, asyncssh.Error) as exc:
            raise ConnectorError(f"SSH to {self.host}:{self.port} failed: {exc}") from exc
        bad = [ln for ln in str(out).splitlines() if ln.strip().startswith("Error")]
        if bad:
            raise ConnectorError(f"device rejected the command: {bad[0].strip()[:300]}")
        return str(out)

    async def test_connection(self) -> TestResult:
        checks: list[CheckResult] = []
        try:
            out = await self._run(["display version"])
        except ConnectorError as exc:
            checks.append(CheckResult("ssh", "SSH login", False, str(exc)[:400]))
            return TestResult(False, checks)
        ver = next((ln.strip() for ln in out.splitlines() if "Version" in ln), "?")[:64]
        checks.append(CheckResult("ssh", "SSH login (host key pinned)", True, ver))
        return TestResult(True, checks, version=ver)

    def _command(self, template: str, target: str, minutes: int | None) -> str:
        cmd = template.replace("{ip}", target)
        if "{timeout}" in cmd:
            cmd = cmd.replace("{timeout}", f"timeout {minutes}" if minutes else "").strip()
        return " ".join(cmd.split())

    async def plan(self, capability: str, target: str, params: dict[str, Any]) -> Plan:
        if capability not in self.CAPABILITIES:
            raise ConnectorError(f"huawei does not support {capability}")
        if ":" in target:
            raise ConnectorError("IPv6 blocking is not supported for Huawei yet")
        minutes = params.get("duration_minutes")
        if capability == "network.block_ip":
            cmd = self._command(self.block_command, target, minutes)
        else:
            cmd = self._command(self.unblock_command, target, None)
        return Plan(
            f"Huawei {self.host}: {cmd}",
            [{"ssh": ["system-view", cmd, "return"]}],
            native_expiry=bool(minutes) and "{timeout}" in self.block_command,
        )

    async def execute(self, plan: Plan) -> dict[str, Any]:
        out = []
        for call in plan.calls:
            text = await self._run(call["ssh"])
            out.append({"call": " ; ".join(call["ssh"]), "status": "ok", "response": text[-1500:]})
        return {"responses": out}


# --------------------------------------------------------------------------- #
# Identity providers: Microsoft Entra ID, Okta
# --------------------------------------------------------------------------- #


class _IdentityAdapter(ResponseAdapter):
    CAPABILITIES = ("identity.disable_user", "identity.enable_user", "identity.revoke_sessions")

    def __init__(self, *, protected_users: str | None = None, **kw: Any) -> None:
        super().__init__(**kw)
        self.protected = [
            p.strip().lower()
            for p in (protected_users or "").replace(",", " ").split()
            if p.strip()
        ]

    def _guard(self, capability: str, *identifiers: Any) -> None:
        """Refuse if any identifier of the account matches a protected pattern.

        Called with the raw request target before resolution and again with every canonical
        identifier the IdP returns (UPN / login, mail, object id), because the IdP resolves an
        object id, short name or alias to the same protected account.
        """
        if capability == "identity.enable_user":
            return
        for ident in identifiers:
            if not isinstance(ident, str) or not ident.strip():
                continue
            low = ident.strip().lower()
            hit = next((p for p in self.protected if fnmatch.fnmatchcase(low, p)), None)
            if hit:
                raise ConnectorError(
                    f"{ident} matches the protected account pattern '{hit}' (break-glass / "
                    "admin); VEXORA never disables it or revokes its sessions"
                )


class EntraID(_IdentityAdapter):
    """Microsoft Graph with an app registration (client credentials).

    Application permissions: User.Read.All, User.EnableDisableAccount.All (or
    User.ReadWrite.All) and User.RevokeSessions.All. Disabling an administrator additionally
    needs a privileged role; VEXORA reports Graph's refusal instead of escalating.
    """

    vendor, product = "microsoft", "entra-id"

    def __init__(self, *, tenant_id: str, client_id: str, client_secret: str, **kw: Any) -> None:
        super().__init__(url="https://graph.microsoft.com/v1.0", **kw)
        self.tenant, self._cid, self._secret = tenant_id, client_id, client_secret
        self._token: str | None = None

    async def _auth_headers(self) -> dict[str, str]:
        if not self._token:
            r = await self.request(
                "POST",
                f"https://login.microsoftonline.com/{quote(self.tenant)}/oauth2/v2.0/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": self._cid,
                    "client_secret": self._secret,
                    "scope": "https://graph.microsoft.com/.default",
                },
            )
            if r.status_code != 200:
                raise ConnectorError(f"Entra ID authentication failed: {self.error(r)}")
            self._token = r.json()["access_token"]
        return {"Authorization": f"Bearer {self._token}"}

    async def test_connection(self) -> TestResult:
        checks: list[CheckResult] = []
        try:
            await self._auth_headers()
            checks.append(CheckResult("auth", "App registration accepted", True, "token issued"))
            checks.append(self.transport_check())
            await self._json("GET", "/users", params={"$top": 1, "$select": "id"})
            checks.append(CheckResult("users", "Users read (User.Read.All)", True, "allowed"))
        except ConnectorError as exc:
            checks.append(CheckResult("auth", "Microsoft Graph access", False, str(exc)[:400]))
            return TestResult(False, checks)
        return TestResult(True, checks)

    async def plan(self, capability: str, target: str, params: dict[str, Any]) -> Plan:
        if capability not in self.CAPABILITIES:
            raise self.unsupported(capability)
        self._guard(capability, target)
        u = await self._json(
            "GET",
            f"/users/{quote(target)}",
            params={"$select": "id,userPrincipalName,mail,displayName,accountEnabled"},
        )
        self._guard(capability, target, u.get("userPrincipalName"), u.get("mail"), u.get("id"))
        uid, upn = u["id"], u.get("userPrincipalName") or target
        state = "enabled" if u.get("accountEnabled") else "disabled"
        if capability == "identity.revoke_sessions":
            return Plan(
                f"Entra ID: revoke all sessions of {upn} ({u.get('displayName') or uid})",
                [{"method": "POST", "path": f"/users/{uid}/revokeSignInSessions", "json": {}}],
                {"user_id": uid, "upn": upn, "state": state},
                reversible=False,
            )
        enable = capability == "identity.enable_user"
        if u.get("accountEnabled") == enable:
            raise ConnectorError(f"{upn} is already {'enabled' if enable else 'disabled'}")
        return Plan(
            f"Entra ID: {'enable' if enable else 'disable'} sign-in for {upn}",
            [{"method": "PATCH", "path": f"/users/{uid}", "json": {"accountEnabled": enable}}],
            {"user_id": uid, "upn": upn, "state": state},
        )


class Okta(_IdentityAdapter):
    """Okta API token (SSWS) of an admin with user management for the target users."""

    vendor, product = "okta", "workforce-identity"

    def __init__(self, *, api_token: str, **kw: Any) -> None:
        super().__init__(**kw)
        self._token = api_token

    async def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"SSWS {self._token}"}

    async def test_connection(self) -> TestResult:
        checks: list[CheckResult] = []
        try:
            await self._json("GET", "/api/v1/users", params={"limit": 1})
            checks.append(CheckResult("auth", "API token accepted", True, "users read allowed"))
            checks.append(self.transport_check())
        except ConnectorError as exc:
            checks.append(CheckResult("auth", "Okta API access", False, str(exc)[:400]))
            return TestResult(False, checks)
        return TestResult(True, checks)

    async def plan(self, capability: str, target: str, params: dict[str, Any]) -> Plan:
        if capability not in self.CAPABILITIES:
            raise self.unsupported(capability)
        self._guard(capability, target)
        u = await self._json("GET", f"/api/v1/users/{quote(target)}")
        uid, status = u["id"], str(u.get("status") or "")
        profile = u.get("profile") or {}
        self._guard(capability, target, profile.get("login"), profile.get("email"), u.get("id"))
        login = profile.get("login") or target
        if capability == "identity.revoke_sessions":
            return Plan(
                f"Okta: clear all sessions of {login}",
                [{"method": "DELETE", "path": f"/api/v1/users/{uid}/sessions", "accept": [204]}],
                {"user_id": uid, "login": login, "status": status},
                reversible=False,
            )
        if capability == "identity.disable_user":
            if status != "ACTIVE":
                raise ConnectorError(f"{login} is {status}; only ACTIVE users can be suspended")
            path, verb = f"/api/v1/users/{uid}/lifecycle/suspend", "suspend"
        else:
            if status != "SUSPENDED":
                raise ConnectorError(f"{login} is {status}, not SUSPENDED")
            path, verb = f"/api/v1/users/{uid}/lifecycle/unsuspend", "unsuspend"
        return Plan(
            f"Okta: {verb} {login}",
            [{"method": "POST", "path": path, "json": {}}],
            {"user_id": uid, "login": login, "status": status},
        )
