"""Velociraptor: forensic collection and YARA scanning through the server's gRPC API.

Authentication is the API client config Velociraptor generates
(``velociraptor config api_client --name vexora --role investigator api.config.yaml``):
mutual TLS with the server's own CA. It is stored encrypted like every credential.

VEXORA never runs arbitrary commands on endpoints ("live shell"). It can only:

* collect a triage package (KAPE targets on Windows, built-in artifacts on Linux),
* scan running processes with a YARA rule the analyst supplies (Windows),
* collect artifacts from a fixed allowlist of read-only built-in artifacts,

each as an approved response action (plan → approval → execute), and read the results back.
Parameters reach VQL as environment variables, never by string concatenation.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Callable
from typing import Any

import yaml

from vexora.automation.response.adapters import Plan
from vexora.integrations.connectors.base import CheckResult, ConnectorError, TestResult

_CLIENT_ID_RE = re.compile(r"^C\.[0-9a-fA-F]{8,32}$")

ALLOWED_ARTIFACTS: dict[str, str] = {
    "Generic.Client.Info": "Client information (OS, users, network)",
    "Windows.System.Pslist": "Running processes (Windows)",
    "Windows.Network.Netstat": "Network connections (Windows)",
    "Windows.System.Services": "Installed services (Windows)",
    "Windows.Sys.StartupItems": "Startup items (Windows)",
    "Windows.System.TaskScheduler": "Scheduled tasks (Windows)",
    "Windows.Forensics.Prefetch": "Prefetch: program execution history (Windows)",
    "Windows.Sys.Users": "Local user accounts (Windows)",
    "Linux.Sys.Pslist": "Running processes (Linux)",
    "Linux.Network.Netstat": "Network connections (Linux)",
    "Linux.Sys.Users": "User accounts (Linux)",
    "Linux.Sys.Crontab": "Cron jobs (Linux)",
}
WINDOWS_TRIAGE = (
    ["Windows.KapeFiles.Targets", "Windows.System.Pslist", "Windows.Network.Netstat"],
    {"Windows.KapeFiles.Targets": {"_SANS_Triage": "Y"}},
)
LINUX_TRIAGE = (
    ["Linux.Sys.Pslist", "Linux.Network.Netstat", "Linux.Sys.Users", "Linux.Sys.Crontab"],
    {},
)
COLLECT_TIMEOUT = 1800
MAX_ROWS = 200

QueryFn = Callable[[list[tuple[str, str]], dict[str, str]], Any]


class Velociraptor:
    vendor, product = "velociraptor", "server"
    CAPABILITIES = (
        "forensics.collect_triage",
        "forensics.yara_scan",
        "forensics.collect_artifacts",
    )

    def __init__(
        self,
        *,
        api_config: str,
        org_id: str | None = None,
        query_fn: QueryFn | None = None,
        **_: Any,
    ) -> None:
        try:
            cfg = yaml.safe_load(api_config)
            self._ca, self._cert = cfg["ca_certificate"], cfg["client_cert"]
            self._key, self._target = cfg["client_private_key"], cfg["api_connection_string"]
        except Exception as exc:
            raise ConnectorError(
                "the API config is not a Velociraptor api_client YAML (ca_certificate, "
                "client_cert, client_private_key, api_connection_string)"
            ) from exc
        self.org_id = org_id or ""
        self._query_fn = query_fn

    async def aclose(self) -> None:
        return None

    # ------------------------------------------------------------------ transport
    def _query_sync(self, statements: list[tuple[str, str]], env: dict[str, str]) -> list[dict]:  # type: ignore[type-arg]
        import grpc

        from vexora.automation.forensics import velociraptor_pb2 as pb

        creds = grpc.ssl_channel_credentials(
            root_certificates=self._ca.encode(),
            private_key=self._key.encode(),
            certificate_chain=self._cert.encode(),
        )
        opts = (("grpc.ssl_target_name_override", "VelociraptorServer"),)
        args = pb.VQLCollectorArgs(
            org_id=self.org_id,
            max_row=MAX_ROWS,
            max_wait=1,
            timeout=120,
            Query=[pb.VQLRequest(Name=n, VQL=v) for n, v in statements],
            env=[pb.VQLEnv(key=k, value=v) for k, v in env.items()],
        )
        rows: list[dict] = []  # type: ignore[type-arg]
        with grpc.secure_channel(self._target, creds, opts) as channel:
            query = channel.unary_stream(
                "/proto.API/Query",
                request_serializer=pb.VQLCollectorArgs.SerializeToString,
                response_deserializer=pb.VQLResponse.FromString,
            )
            for resp in query(args, timeout=150):
                if resp.Response:
                    rows.extend(json.loads(resp.Response))
                elif resp.log and "error" in resp.log.lower():
                    raise ConnectorError(f"Velociraptor: {resp.log.strip()[:300]}")
        return rows

    async def query(self, statements: list[tuple[str, str]], env: dict[str, str]) -> list[dict]:  # type: ignore[type-arg]
        try:
            if self._query_fn is not None:
                return await self._query_fn(statements, env)  # type: ignore[no-any-return]
            return await asyncio.to_thread(self._query_sync, statements, env)
        except ConnectorError:
            raise
        except Exception as exc:
            raise ConnectorError(
                f"Velociraptor API: {type(exc).__name__}: {str(exc)[:300]}"
            ) from exc

    # ------------------------------------------------------------------ connector
    def transport_check(self) -> CheckResult:
        return CheckResult("tls", "Mutual TLS", True, "client certificate from the API config")

    async def test_connection(self) -> TestResult:
        checks: list[CheckResult] = []
        try:
            rows = await self.query([("info", "SELECT Hostname, OS FROM info()")], {})
            checks.append(
                CheckResult(
                    "api",
                    "API client accepted",
                    True,
                    f"server {rows[0].get('Hostname') if rows else '?'}",
                )
            )
            checks.append(self.transport_check())
            n = await self.query([("clients", "SELECT count() AS n FROM clients() GROUP BY 1")], {})
            checks.append(
                CheckResult(
                    "clients", "Clients readable", True, f"{(n[0].get('n') if n else 0)} clients"
                )
            )
        except ConnectorError as exc:
            checks.append(CheckResult("api", "Velociraptor API", False, str(exc)[:400]))
            return TestResult(False, checks)
        return TestResult(True, checks)

    async def _client(self, host: str) -> dict[str, Any]:
        """Resolve a response target to exactly one client: the host name (case-insensitive)
        or the client id must match exactly. The server's 'host:' search is a prefix/fuzzy
        search, so its other rows ('web' finding 'web01') are never used as a target."""
        by_id = bool(_CLIENT_ID_RE.match(host))
        source = "clients(client_id=Host)" if by_id else "clients(search='host:' + Host)"
        rows = await self.query(
            [
                (
                    "client",
                    "SELECT client_id, os_info.hostname AS hostname, os_info.system AS os, "  # noqa: S608 (constants only; the host goes in via env)
                    f"last_seen_at FROM {source}",
                )
            ],
            {"Host": host},
        )
        want = host.lower()
        exact = [
            r
            for r in rows
            if str(r.get("hostname", "")).lower() == want
            or str(r.get("client_id", "")).lower() == want
        ]
        if not exact:
            raise ConnectorError(
                f"no Velociraptor client with exactly the host name or client id '{host}'"
            )
        if len(exact) > 1:
            raise ConnectorError(
                f"{len(exact)} Velociraptor clients are named '{host}'; refusing to guess"
            )
        return exact[0]

    async def plan(self, capability: str, target: str, params: dict[str, Any]) -> Plan:
        if capability not in self.CAPABILITIES:
            raise ConnectorError(f"Velociraptor does not support {capability}")
        c = await self._client(target)
        cid, osname = str(c["client_id"]), str(c.get("os") or "").lower()
        if capability == "forensics.collect_triage":
            artifacts, spec = WINDOWS_TRIAGE if osname == "windows" else LINUX_TRIAGE
            what = (
                "KAPE SANS triage + processes + network"
                if osname == "windows"
                else "Linux triage artifacts"
            )
        elif capability == "forensics.yara_scan":
            if osname != "windows":
                raise ConnectorError("YARA process scanning is offered for Windows clients")
            artifacts = ["Windows.Detection.Yara.Process"]
            spec = {"Windows.Detection.Yara.Process": {"YaraRule": params["yara_rule"]}}
            what = "YARA scan of running processes"
        else:
            artifacts, spec = list(params["artifacts"]), {}
            what = ", ".join(artifacts)
        return Plan(
            f"Velociraptor: collect on {target} ({cid}, {osname or 'unknown OS'}): {what}",
            [{"collect": {"client_id": cid, "artifacts": artifacts, "spec": spec}}],
            {"client_id": cid, "os": osname},
            reversible=False,
        )

    async def execute(self, plan: Plan) -> dict[str, Any]:
        out = []
        for call in plan.calls:
            c = call["collect"]
            rows = await self.query(
                [
                    (
                        "collect",
                        "SELECT collect_client(client_id=ClientId, "  # noqa: S608 (constants only; inputs via env)
                        "artifacts=parse_json_array(data=Artifacts), spec=parse_json(data=Spec), "
                        f"timeout={COLLECT_TIMEOUT}) AS Flow FROM scope()",
                    ),
                ],
                {
                    "ClientId": c["client_id"],
                    "Artifacts": json.dumps(c["artifacts"]),
                    "Spec": json.dumps(c["spec"]),
                },
            )
            flow = (rows[0].get("Flow") if rows else None) or {}
            fid = flow.get("flow_id") if isinstance(flow, dict) else None
            if not fid:
                raise ConnectorError("Velociraptor did not schedule the collection")
            out.append({"client_id": c["client_id"], "flow_id": fid, "artifacts": c["artifacts"]})
        return {"collections": out}

    async def results(self, client_id: str, flow_id: str, artifacts: list[str]) -> dict[str, Any]:
        """State of a collection and up to MAX_ROWS rows per artifact (read only)."""
        env = {"ClientId": client_id, "FlowId": flow_id}
        st = await self.query(
            [
                (
                    "flow",
                    "SELECT state, total_collected_rows, total_uploaded_files, status "
                    "FROM flows(client_id=ClientId, flow_id=FlowId)",
                )
            ],
            env,
        )
        state = st[0] if st else {}
        data: dict[str, Any] = {}
        if str(state.get("state", "")).upper() == "FINISHED":
            for art in artifacts:
                rows = await self.query(
                    [
                        (
                            "rows",
                            f"SELECT * FROM source(client_id=ClientId, flow_id=FlowId, "  # noqa: S608 (constant limit; inputs via env)
                            f"artifact=Artifact) LIMIT {MAX_ROWS}",
                        )
                    ],
                    {**env, "Artifact": art},
                )
                data[art] = rows
        return {"state": state, "rows": data}
