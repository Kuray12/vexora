"""Orchestrator worker process (``vexora worker``).

One loop per process: heartbeat, scheduler tick, claim runnable steps up to
the concurrency limit, execute them as asyncio tasks. Several worker
processes may run in parallel; leasing and unique constraints keep work
exactly-once per attempt.
"""

from __future__ import annotations

import asyncio
import logging
import os
import signal
import socket
import uuid

from sqlalchemy.dialects.postgresql import insert

from vexora.ai_intelligence.orchestration import engine, scheduler
from vexora.ai_intelligence.orchestration.models import WorkerHeartbeat
from vexora.config import get_settings
from vexora.db.base import utcnow
from vexora.db.session import dispose_engine, get_sessionmaker

log = logging.getLogger("vexora.worker")

HEARTBEAT_EVERY = 10.0
SCHEDULER_EVERY = 5.0
MAX_PARALLEL_SYNCS = 2
MAX_PARALLEL_ANALYSES = 2  # investigation AI work (model calls can be slow)


async def _heartbeat(worker_id: str, started, concurrency: int, active: int) -> None:  # type: ignore[no-untyped-def]
    async with get_sessionmaker()() as db:
        stmt = insert(WorkerHeartbeat).values(
            worker_id=worker_id,
            hostname=socket.gethostname(),
            version=get_settings().version,
            concurrency=concurrency,
            started_at=started,
            last_seen_at=utcnow(),
            active_steps=active,
        )
        await db.execute(
            stmt.on_conflict_do_update(
                index_elements=["worker_id"],
                set_={"last_seen_at": utcnow(), "active_steps": active},
            )
        )
        await db.commit()


async def _run_step(step_id: uuid.UUID, worker_id: str) -> None:
    try:
        async with get_sessionmaker()() as db:
            await engine.execute_step(db, step_id, worker_id)
    except Exception:
        log.exception("step execution crashed", extra={"step": str(step_id)})


async def _run_sync(connector_id: uuid.UUID) -> None:
    from vexora.integrations.connectors import service as integrations
    from vexora.integrations.connectors.models import Connector

    try:
        async with get_sessionmaker()() as db:
            c = await db.get(Connector, connector_id)
            if c is not None and c.enabled:
                job = await integrations.sync(db, c)
                log.info(
                    "connector sync",
                    extra={
                        "connector": c.name,
                        "status": job.status,
                        "fetched": job.fetched,
                        "inserted": job.inserted,
                        "runs_created": job.runs_created,
                    },
                )
    except Exception:
        log.exception("connector sync task crashed", extra={"connector": str(connector_id)})


async def _run_analysis(analysis_id: uuid.UUID) -> None:
    from vexora.soc_operations.investigations import analysis

    try:
        await analysis.execute(analysis_id)
    except Exception:
        log.exception("analysis task crashed", extra={"analysis": str(analysis_id)})


DETECTION_EVERY = 300.0  # seconds between detection cycles (enabled Sigma rules)


async def _run_detection() -> None:
    from vexora.threat_intelligence.detection import runner

    try:
        await runner.run_cycle()
    except Exception:
        log.exception("detection cycle crashed")


RESPONSE_EVERY = 60.0  # automatic playbooks on new alerts, expiry of time-limited blocks


async def _run_response() -> None:
    from vexora.automation.response import playbooks, service

    try:
        async with get_sessionmaker()() as db:
            await playbooks.run_auto(db)
        async with get_sessionmaker()() as db:
            await service.expire_due(db)
        from vexora.soc_operations import sla

        async with get_sessionmaker()() as db:
            try:  # stamp SLA due times, notify targets at risk / breached (once each)
                await asyncio.wait_for(sla.tick(db), timeout=50)
            except Exception:
                log.exception("SLA check failed")
                await db.rollback()
        from vexora.core import retention

        async with get_sessionmaker()() as db:
            await retention.run_if_due(db)
        from vexora.core.system import updates

        async with get_sessionmaker()() as db:
            await updates.auto_install_if_due(db)
    except Exception:
        log.exception("response cycle crashed")


BRAND_EVERY = 60.0  # brand monitoring: discovery, CT and lookalike checks when due
ASSETS_EVERY = 300.0  # asset inventory discovery (alerts; Velociraptor every 6 h)


async def _run_brand() -> None:
    from vexora.threat_intelligence.brand import service as brand

    try:
        async with get_sessionmaker()() as db:
            await asyncio.wait_for(brand.tick(db), timeout=1200)
    except Exception:
        log.exception("brand monitoring cycle crashed")


async def _run_assets() -> None:
    from vexora.soc_operations.assets import service as assets

    try:
        async with get_sessionmaker()() as db:
            await asyncio.wait_for(assets.run_discovery(db), timeout=600)
    except Exception:
        log.exception("asset discovery crashed")


async def run_worker(concurrency: int = 4, poll_seconds: float = 1.0) -> None:
    worker_id = f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:6]}"
    started = utcnow()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # Windows dev
            pass

    tasks: set[asyncio.Task[None]] = set()
    sync_tasks: set[asyncio.Task[None]] = set()
    analysis_tasks: set[asyncio.Task[None]] = set()
    last_hb = last_sched = 0.0
    last_det = 0.0
    det_task: asyncio.Task[None] | None = None
    last_resp = 0.0
    resp_task: asyncio.Task[None] | None = None
    last_brand = 0.0
    brand_task: asyncio.Task[None] | None = None
    last_assets = 0.0
    assets_task: asyncio.Task[None] | None = None
    agent_task: asyncio.Task[None] | None = None
    log.info("worker started", extra={"worker_id": worker_id, "concurrency": concurrency})
    while not stop.is_set():
        now = loop.time()
        try:
            if now - last_hb >= HEARTBEAT_EVERY:
                await _heartbeat(worker_id, started, concurrency, len(tasks))
                last_hb = now
            if now - last_sched >= SCHEDULER_EVERY:
                async with get_sessionmaker()() as db:
                    await scheduler.tick(db)
                    from vexora.ai_intelligence.copilot import tasks as agent_tasks

                    await agent_tasks.tick(db)
                    from vexora.ai_intelligence.telegram import service as telegram
                    from vexora.threat_intelligence.news import service as news

                    try:  # bot polling (no inbound port); bounded so it never stalls the loop
                        await asyncio.wait_for(telegram.tick(db), timeout=60)
                    except Exception:
                        log.exception("telegram poll failed")
                        await db.rollback()
                    from vexora.integrations.notify import service as notify

                    try:  # notification queue (Slack/Discord/Email/Telegram), with retries
                        await asyncio.wait_for(notify.deliver(db), timeout=90)
                    except Exception:
                        log.exception("notification delivery failed")
                        await db.rollback()
                    try:  # outbound feeds must never stall the scheduler loop
                        await asyncio.wait_for(news.tick(db), timeout=150)
                    except Exception:
                        log.exception("news fetch failed")
                        await db.rollback()
                    if agent_task is None or agent_task.done():
                        rid = await agent_tasks.claim(db)
                        if rid is not None:
                            agent_task = asyncio.create_task(agent_tasks.execute(rid))
                    free_sync = MAX_PARALLEL_SYNCS - len(sync_tasks)
                    if free_sync > 0:
                        from vexora.integrations.connectors.service import claim_due

                        for cid in await claim_due(db, free_sync):
                            st = asyncio.create_task(_run_sync(cid))
                            sync_tasks.add(st)
                            st.add_done_callback(sync_tasks.discard)
                last_sched = now
            if now - last_det >= DETECTION_EVERY and (det_task is None or det_task.done()):
                det_task = asyncio.create_task(_run_detection())
                last_det = now
            if now - last_resp >= RESPONSE_EVERY and (resp_task is None or resp_task.done()):
                resp_task = asyncio.create_task(_run_response())
                last_resp = now
            if now - last_brand >= BRAND_EVERY and (brand_task is None or brand_task.done()):
                brand_task = asyncio.create_task(_run_brand())
                last_brand = now
            if now - last_assets >= ASSETS_EVERY and (assets_task is None or assets_task.done()):
                assets_task = asyncio.create_task(_run_assets())
                last_assets = now
            free_an = MAX_PARALLEL_ANALYSES - len(analysis_tasks)
            if free_an > 0:
                from vexora.soc_operations.investigations import analysis

                async with get_sessionmaker()() as db:
                    await analysis.fail_expired(db)
                    for aid in await analysis.claim(db, free_an):
                        at = asyncio.create_task(_run_analysis(aid))
                        analysis_tasks.add(at)
                        at.add_done_callback(analysis_tasks.discard)
            free = concurrency - len(tasks)
            if free > 0:
                async with get_sessionmaker()() as db:
                    ids = await engine.claim_steps(db, worker_id, free)
                for sid in ids:
                    t = asyncio.create_task(_run_step(sid, worker_id))
                    tasks.add(t)
                    t.add_done_callback(tasks.discard)
        except Exception:
            log.exception("worker loop error")
        try:
            await asyncio.wait_for(stop.wait(), timeout=poll_seconds)
        except TimeoutError:
            pass

    log.info("worker stopping; waiting for active steps", extra={"active": len(tasks)})
    pending = (
        tasks
        | sync_tasks
        | analysis_tasks
        | ({det_task} if det_task and not det_task.done() else set())
        | ({brand_task} if brand_task and not brand_task.done() else set())
        | ({assets_task} if assets_task and not assets_task.done() else set())
    )
    if pending:
        await asyncio.wait(pending, timeout=30)
    await dispose_engine()
