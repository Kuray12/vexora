"""Operator commands.

vexora sync-registry        (alias: sync-rbac) permissions, system roles, agents
vexora import-sigma-library  bundled Sigma libraries, SigmaHQ + agentic (keeps enable state)
vexora worker [--concurrency N]
vexora sandbox-runner --dir /sandbox   (code steps of skills; run only in the sandbox container)
vexora syslog-receiver [--udp 5514] [--tcp 5514] [--tls 6514 --tls-cert C --tls-key K [--tls-ca CA]]
vexora create-superadmin --email a@b.c --username admin --full-name "Jane Doe"
    [--organization "Acme Corp"] [--password-stdin]
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import sys

from sqlalchemy import select

from vexora.api.context import Actor
from vexora.core.identity import user_service
from vexora.core.identity.schemas import _email
from vexora.core.rbac import service as rbac
from vexora.core.rbac.models import Role
from vexora.core.rbac.registry import ALL_PERMISSION_CODES, SUPER_ADMIN
from vexora.core.security import passwords
from vexora.core.settings import service as settings_service
from vexora.db.session import dispose_engine, get_sessionmaker


async def _sync_registry() -> None:
    from vexora.ai_intelligence.orchestration.agents import sync_agents

    async with get_sessionmaker()() as db:
        result = await rbac.sync_registry(db)
        result["agents"] = await sync_agents(db)
        await db.commit()
    print(f"Registry synchronised: {result}")


async def _create_superadmin(args: argparse.Namespace) -> int:
    try:
        email = _email(args.email)
    except ValueError:
        print("error: invalid e-mail address", file=sys.stderr)
        return 2

    if args.password_stdin:
        # Windows PowerShell pipes a UTF-8 BOM and "\r\n"; neither is part of the password.
        password = sys.stdin.readline().removeprefix("\N{BYTE ORDER MARK}").rstrip("\r\n")
    else:
        password = getpass.getpass("Password: ")
        if password != getpass.getpass("Repeat password: "):
            print("error: passwords do not match", file=sys.stderr)
            return 2

    system = Actor(user_id=None, label="cli:create-superadmin", permissions=ALL_PERMISSION_CODES)
    async with get_sessionmaker()() as db:
        await rbac.sync_registry(db)
        await db.commit()
        sec = (await settings_service.load(db)).security
        problems = passwords.validate_password(
            password,
            passwords.PasswordPolicy(sec.password_min_length),
            username=args.username,
            email=email,
        )
        if problems:
            for p in problems:
                print(f"error: {p}", file=sys.stderr)
            return 2
        role = await db.scalar(select(Role).where(Role.key == SUPER_ADMIN))
        assert role is not None
        user, _ = await user_service.create_user(
            db,
            system,
            email=email,
            username=args.username,
            full_name=args.full_name,
            role_ids=[role.id],
            password=password,
            must_change_password=False,
        )
        if args.organization:
            await settings_service.update(
                db,
                system,
                settings_service.SettingsPatch(
                    organization=settings_service.OrganizationPatch(name=args.organization)
                ),
            )
    print(f"Super Admin created: {user.email} ({user.id})")
    return 0


def _skill_tooling(args: argparse.Namespace) -> int:
    """Publisher tooling (offline, no database): key generation and package signing."""
    import json
    from pathlib import Path

    from vexora.ai_intelligence.skills import manifest as mf
    from vexora.ai_intelligence.skills.service import keygen, sign

    if args.cmd == "skill-keygen":
        pem, pub = keygen()
        print(pem, end="")
        print(f"# public key (register under Marketplace -> Trusted publishers): {pub}")
        return 0
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    review = mf.review(manifest)
    if not review["ok"]:
        print("error: the manifest fails the security review:")
        for err in review["errors"]:
            print(f"  {err}")
        return 1
    package = sign(manifest, Path(args.key).read_text(encoding="utf-8"))
    Path(args.out).write_text(json.dumps(package, indent=2), encoding="utf-8")
    print(f"signed {manifest['key']} {manifest['version']} (key {package['key_id']}) -> {args.out}")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(prog="vexora")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("sync-registry", help="Synchronise permissions, system roles and agents")
    sub.add_parser("sync-rbac", help="Alias of sync-registry")
    sub.add_parser("skill-keygen", help="Create an Ed25519 key pair for signing skill packages")
    sg = sub.add_parser(
        "skill-sign", help="Sign a skill manifest (JSON) into an installable package"
    )
    sg.add_argument("manifest", help="path to the manifest JSON")
    sg.add_argument("--key", required=True, help="path to the Ed25519 private key (PEM)")
    sg.add_argument("--out", required=True, help="path of the package JSON to write")
    il = sub.add_parser(
        "import-sigma-library", help="Import the bundled Sigma libraries (SigmaHQ, agentic)"
    )
    il.add_argument("--force", action="store_true", help="Re-import even if this release is loaded")
    re_ = sub.add_parser(
        "reencrypt", help="Re-encrypt stored secrets and objects with the current secret key"
    )
    re_.add_argument("--dry-run", action="store_true", help="Only report what uses an old key")
    sub.add_parser("audit-verify", help="Verify the audit log hash chain")
    sub.add_parser("retention-run", help="Apply the configured retention periods now")
    sr = sub.add_parser(
        "sandbox-runner",
        help="Execute skill code steps from a shared directory (only inside the isolated "
        "sandbox container: no network, read-only, no capabilities)",
    )
    sr.add_argument("--dir", required=True, help="shared directory with the API and worker")
    sr.add_argument("--once", action="store_true", help="handle at most one job and exit")
    sl = sub.add_parser(
        "syslog-receiver",
        help="Receive firewall / network security syslog for connectors set to import by syslog",
    )
    sl.add_argument("--udp", type=int, default=5514, help="UDP port (0 = off)")
    sl.add_argument("--tcp", type=int, default=5514, help="TCP port (0 = off)")
    sl.add_argument("--tls", type=int, default=0, help="TLS port (0 = off), e.g. 6514")
    sl.add_argument("--tls-cert", help="PEM certificate chain for TLS")
    sl.add_argument("--tls-key", help="PEM private key for TLS")
    sl.add_argument("--tls-ca", help="PEM CA: require client certificates signed by it")
    w = sub.add_parser("worker", help="Run the orchestrator worker (scheduler + agent steps)")
    w.add_argument("--concurrency", type=int, default=4)
    p = sub.add_parser("create-superadmin", help="Create a Super Admin account")
    p.add_argument("--email", required=True)
    p.add_argument("--username", required=True)
    p.add_argument("--full-name", required=True)
    p.add_argument("--organization", help="Organisation display name (optional)")
    p.add_argument("--password-stdin", action="store_true", help="Read password from stdin")
    args = parser.parse_args()
    if args.cmd in ("skill-keygen", "skill-sign"):
        sys.exit(_skill_tooling(args))
    if args.cmd == "sandbox-runner":
        from pathlib import Path

        from vexora.ai_intelligence.skills.sandbox import run_runner

        # No database, no secrets: the runner only sees the shared job directory.
        print(f"sandbox runner: watching {args.dir}", flush=True)
        run_runner(Path(args.dir), once=args.once)
        sys.exit(0)

    if args.cmd == "syslog-receiver":
        from vexora.integrations.syslog import receiver

        tls = None
        if args.tls:
            if not (args.tls_cert and args.tls_key):
                parser.error("--tls needs --tls-cert and --tls-key")
            tls = receiver.tls_context(args.tls_cert, args.tls_key, args.tls_ca)
        asyncio.run(
            receiver.run(
                udp_port=args.udp or None,
                tcp_port=args.tcp or None,
                tls_port=args.tls or None,
                tls=tls,
            )
        )
        sys.exit(0)

    async def run() -> int:
        try:
            if args.cmd in ("sync-registry", "sync-rbac"):
                await _sync_registry()
                return 0
            if args.cmd == "import-sigma-library":
                from vexora.db.session import get_sessionmaker
                from vexora.threat_intelligence.detection.analytics import sync_pack
                from vexora.threat_intelligence.detection.library import import_all

                async with get_sessionmaker()() as db:
                    res = await import_all(db, force=args.force)
                    pack = await sync_pack(db)
                    from vexora.automation.response.playbooks import sync_builtin

                    books = await sync_builtin(db)
                    from vexora.ai_intelligence.skills.community import seed_defaults

                    skills = await seed_defaults(db)
                print(f"Sigma library: {res}")
                print(f"Default agent skills: {skills}")
                print(f"VEXORA analytics: {pack}")
                print(f"VEXORA playbooks: {books}")
                return 0
            if args.cmd in ("reencrypt", "audit-verify", "retention-run"):
                from vexora.db.session import get_sessionmaker

                async with get_sessionmaker()() as db:
                    if args.cmd == "reencrypt":
                        from vexora.core.security import reencrypt

                        out = await reencrypt.run(db, dry_run=args.dry_run)
                    elif args.cmd == "audit-verify":
                        from vexora.core.audit import chain

                        out = await chain.verify(db)
                    else:
                        from vexora.core import retention

                        out = await retention.run(db)
                print(json.dumps(out, indent=2, default=str))
                failed = out.get("errors") or (args.cmd == "audit-verify" and not out["ok"])
                return 1 if failed else 0
            if args.cmd == "worker":
                from vexora.ai_intelligence.orchestration.worker import run_worker
                from vexora.api.logging import configure_logging
                from vexora.config import get_settings

                configure_logging(get_settings().log_level)
                await run_worker(concurrency=max(1, min(args.concurrency, 32)))
                return 0
            return await _create_superadmin(args)
        except Exception as exc:  # surface domain errors cleanly
            msg = getattr(exc, "message", str(exc))
            print(f"error: {msg}", file=sys.stderr)
            return 1
        finally:
            await dispose_engine()

    sys.exit(asyncio.run(run()))


if __name__ == "__main__":
    main()
