"""Response adapter of syslog-connected firewalls: blocking publishes the address in the feed."""

from __future__ import annotations

import ipaddress
import uuid
from typing import TYPE_CHECKING, Any, Literal

from vexora.automation.response.adapters import Plan
from vexora.automation.response.capabilities import canonical_ip
from vexora.automation.response.feed import repository as repo
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors.base import CheckResult, ConnectorError, TestResult
from vexora.integrations.syslog.status import receiver_check

if TYPE_CHECKING:
    from vexora.integrations.connectors.models import Connector

BLOCK, UNBLOCK = "network.block_ip", "network.unblock_ip"
Operation = Literal["add", "remove"]


class FeedAdapter:
    """Plans and executes Block / Unblock IP as feed changes.

    The adapter keeps its state in VEXORA's database, so it needs the connector it serves;
    ``build_adapter`` binds it right after construction.
    """

    CAPABILITIES = (BLOCK, UNBLOCK)

    def __init__(self, cfg: Any, vendor: str, label: str) -> None:
        self.cfg, self.vendor, self.label = cfg, vendor, label
        self._connector_id: uuid.UUID | None = None

    def bind(self, connector: Connector) -> None:
        self._connector_id = uuid.UUID(str(connector.id))

    async def aclose(self) -> None:
        return None

    @property
    def connector_id(self) -> uuid.UUID:
        if self._connector_id is None:
            raise ConnectorError("blocklist feed adapter used without a connector")
        return self._connector_id

    @property
    def _feed_enabled(self) -> bool:
        return getattr(self.cfg, "response_mode", "none") == "feed"

    # ------------------------------------------------------------------------- response

    async def plan(self, capability: str, target: str, params: dict[str, Any]) -> Plan:
        if capability not in self.CAPABILITIES:
            raise ConnectorError(f"{self.label} does not support {capability}")
        if not self._feed_enabled:
            raise ConnectorError("response actions are off for this connector")
        try:
            ip = str(canonical_ip(ipaddress.ip_address(target.strip())))
        except ValueError as exc:
            raise ConnectorError(f"{target!r} is not an IP address") from exc
        op: Operation = "add" if capability == BLOCK else "remove"
        where = "to" if op == "add" else "from"
        return Plan(
            f"{self.label}: {op} {ip} {where} the VEXORA blocklist feed "
            "(takes effect when the firewall next pulls the feed)",
            [{"method": "FEED", "op": op, "value": ip}],
            resolved={"connector": str(self.connector_id)},
        )

    async def execute(self, plan: Plan) -> dict[str, Any]:
        cid, responses = self.connector_id, []
        async with get_sessionmaker()() as db:
            for call in plan.calls:
                op, value = call["op"], str(call["value"])
                try:
                    if op == "add":
                        await repo.add_entry(db, cid, value)
                    else:
                        await repo.remove_entry(db, cid, value)
                        if ":" not in value:  # also withdraw a legacy ::ffff: (IPv4-mapped) row
                            await repo.remove_entry(db, cid, f"::ffff:{value}")
                except repo.FeedFullError as exc:
                    raise ConnectorError(str(exc)) from exc
                responses.append({"call": f"feed {op} {value}", "status": "ok"})
            await db.commit()
        return {"responses": responses}

    # ------------------------------------------------------------------------- health

    async def test_connection(self) -> TestResult:
        checks: list[CheckResult] = []
        ok = True
        if getattr(self.cfg, "ingest_alerts", "off") == "syslog":
            receiver = await receiver_check(getattr(self.cfg, "syslog_sources", None))
            checks.extend(receiver.checks)
            ok = receiver.ok
        if self._feed_enabled:
            checks.extend(await self._feed_checks())
        return TestResult(ok, checks)

    async def _feed_checks(self) -> list[CheckResult]:
        """Informational: credentials are generated, and the firewall configured, after saving."""
        async with get_sessionmaker()() as db:
            feed = await repo.state(db, self.connector_id)
        credentials = (
            "generated"
            if feed and feed.token_sha256
            else "not generated yet: open the connector and generate them, then configure the "
            "firewall"
        )
        pulled = (
            f"last pull {feed.last_pull_at.isoformat()} from {feed.last_pull_ip}"
            if feed and feed.last_pull_at
            else "not pulled yet"
        )
        return [
            CheckResult("feed_credentials", "Blocklist feed credentials", True, credentials),
            CheckResult("feed_pull", "Firewall pulls the feed", True, pulled),
        ]
