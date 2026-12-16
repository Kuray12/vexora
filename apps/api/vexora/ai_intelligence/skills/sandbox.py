"""Code steps of skills, executed only by the separate sandbox runner.

The API and the worker never execute skill code. A ``sandbox.python`` step is handed to the
sandbox runner (``vexora sandbox-runner``, an optional compose service with no network, a
read-only root file system, no capabilities and resource limits) through a shared directory:

    <dir>/heartbeat.json         written by the runner every few seconds
    <dir>/jobs/<id>/job.json     written by the API/worker (directory renamed into place)
    <dir>/results/<id>.json      written by the runner (file renamed into place)

The runner claims a job by renaming its directory, copies it to a private temporary
directory, deletes it from the shared directory and runs the code in a child process with
rlimits (POSIX), a wall-clock timeout, a minimal environment, the job directory as working
directory and the input JSON on stdin. The code receives the input as ``INPUT`` and sets
``RESULT``; the child writes ``RESULT`` as JSON to stdout. An audit hook in the child refuses
network, process, ctypes and file access outside the job directory. That hook is defence in
depth, not the isolation boundary: the boundary is the runner container.

Only this module's standard-library code runs in the runner: it imports nothing else.
"""

from __future__ import annotations

import ast
import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_CODE = 20_000  # characters of code per step
MAX_INPUT = 256_000  # bytes of input JSON
MAX_OUTPUT = 64_000  # bytes of output JSON
MAX_JOB_FILE = MAX_CODE * 4 + MAX_INPUT + 4096
DEFAULT_TIMEOUT = 10
MAX_TIMEOUT = 30
HEARTBEAT_FRESH = 20.0  # seconds
HEARTBEAT_EVERY = 5.0
STALE_AFTER = 600.0  # seconds before leftovers are removed

# Pure computation modules of the standard library. No file, process or network modules.
ALLOWED_MODULES = frozenset(
    {
        "abc",
        "array",
        "base64",
        "binascii",
        "bisect",
        "calendar",
        "collections",
        "copy",
        "csv",
        "dataclasses",
        "datetime",
        "decimal",
        "difflib",
        "email",
        "enum",
        "fnmatch",
        "fractions",
        "functools",
        "hashlib",
        "heapq",
        "hmac",
        "html",
        "io",
        "ipaddress",
        "itertools",
        "json",
        "math",
        "numbers",
        "operator",
        "pprint",
        "random",
        "re",
        "statistics",
        "string",
        "struct",
        "textwrap",
        "typing",
        "unicodedata",
        "urllib.parse",
        "uuid",
        "zlib",
    }
)
FORBIDDEN_NAMES = frozenset(
    {
        "__import__",
        "eval",
        "exec",
        "compile",
        "open",
        "input",
        "breakpoint",
        "globals",
        "locals",
        "vars",
        "getattr",
        "setattr",
        "delattr",
        "memoryview",
        "exit",
        "quit",
        "help",
    }
)

# Names that reach attributes, or evaluate code, from a string: a string is invisible to the
# dunder check below ("__class__" can be built at run time). Refused as attribute, as
# imported name and as plain name. (getattr itself is in FORBIDDEN_NAMES.)
STRING_ACCESS_NAMES = frozenset(
    {
        "attrgetter",  # operator.attrgetter("__class__")
        "methodcaller",  # operator.methodcaller("__subclasses__")
        "Formatter",  # string.Formatter().get_field("0.__class__", ...) returns the object
        "get_field",
        "ForwardRef",  # typing: evaluates its string
        "get_type_hints",  # evaluates string annotations
        "evaluate_forward_ref",
        "_evaluate",
        "_eval_type",
    }
)
# A literal naming one of these, e.g. "{0.__class__}".format(x) or attrgetter's argument.
DUNDER_STRING = re.compile(
    r"__(?:class|bases?|mro|subclasses|globals|builtins|dict|code|closure|func|self|"
    r"module|import|getattribute|getattr|reduce|reduce_ex|init|new|loader|spec|"
    r"call|getitem|traceback|frame|f_\w+|tb_\w+|gi_\w+|cr_\w+)__"
)


# --------------------------------------------------------------------------- static review


def check_code(code: Any) -> list[str]:
    """Errors of a code step's source (empty = acceptable). Never executes anything.

    This is a review aid (stdlib computation modules only, no dynamic imports, no dunder
    access); the isolation boundary is the sandbox runner container.
    """
    if not isinstance(code, str) or not code.strip():
        return ["code must be a non-empty string"]
    if len(code) > MAX_CODE:
        return [f"code is longer than {MAX_CODE:,} characters"]
    if "{{" in code:
        return ["code must be a literal: references ({{ ... }}) are not allowed in code"]
    try:
        tree = ast.parse(code, filename="skill.py", mode="exec")
    except SyntaxError as exc:
        return [f"code does not parse: {exc.msg} (line {exc.lineno})"]
    errors: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if not _module_ok(a.name):
                    errors.append(f"import of '{a.name}' is not allowed")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if node.level or not mod:
                errors.append("relative imports are not allowed")
            elif not _module_ok(mod) and not any(_module_ok(f"{mod}.{a.name}") for a in node.names):
                errors.append(f"import from '{mod}' is not allowed")
            for a in node.names:
                if a.name in STRING_ACCESS_NAMES or a.name == "*":
                    errors.append(f"import of '{a.name}' from '{mod}' is not allowed")
        elif isinstance(node, ast.Name):
            if (
                node.id in FORBIDDEN_NAMES
                or node.id in STRING_ACCESS_NAMES
                or (node.id.startswith("__") and node.id != "__name__")
            ):
                errors.append(f"use of '{node.id}' is not allowed (line {node.lineno})")
        elif isinstance(node, ast.Attribute) and node.attr.startswith("__"):
            errors.append(f"dunder attribute '{node.attr}' is not allowed (line {node.lineno})")
        elif isinstance(node, ast.Attribute) and node.attr in STRING_ACCESS_NAMES:
            errors.append(f"use of '{node.attr}' is not allowed (line {node.lineno})")
        elif isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            text = node.value if isinstance(node.value, str) else node.value.decode("latin-1")
            if DUNDER_STRING.search(text):
                errors.append(f"a string naming a dunder attribute (line {node.lineno})")
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            continue
    return sorted(set(errors))[:20]


def _module_ok(name: str) -> bool:
    parts = name.split(".")
    return any(".".join(parts[:i]) in ALLOWED_MODULES for i in range(1, len(parts) + 1))


# --------------------------------------------------------------------------- client (API/worker)


class SandboxUnavailable(Exception):
    """No runner is answering on the shared directory. Message is operator-readable."""


class SandboxFailed(Exception):
    """The code ran and failed (error, timeout, invalid output). Message is safe to show."""


def sandbox_dir() -> Path | None:
    from vexora.config import get_settings

    d = (get_settings().sandbox_dir or "").strip()
    return Path(d) if d else None


def status(root: Path | None = None) -> dict[str, Any]:
    """Whether a sandbox runner is configured and alive (fresh heartbeat in the shared dir)."""
    root = root if root is not None else sandbox_dir()
    if root is None:
        return {
            "configured": False,
            "available": False,
            "reason": "VEXORA_SANDBOX_DIR is not set (the sandbox runner is optional)",
        }
    hb = root / "heartbeat.json"
    try:
        info = json.loads(hb.read_text(encoding="utf-8")[:4096])
        age = time.time() - float(info.get("ts", 0))
    except (OSError, ValueError, TypeError, AttributeError):
        return {
            "configured": True,
            "available": False,
            "reason": "no heartbeat from the sandbox runner (start it with "
            "`docker compose --profile sandbox up -d sandbox`)",
        }
    fresh = -5 <= age <= HEARTBEAT_FRESH
    return {
        "configured": True,
        "available": fresh,
        "reason": None if fresh else f"last heartbeat {int(age)} s ago",
        "last_heartbeat_age_s": round(age, 1),
        "runner": {k: info.get(k) for k in ("version", "rlimits", "python", "limits")},
    }


def _write_json_atomic(path: Path, data: Any) -> None:
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    tmp.write_text(json.dumps(data, default=str), encoding="utf-8")
    os.replace(tmp, path)


def submit(root: Path, code: str, data: Any, timeout: int) -> str:
    """Write a job; returns its id. Raises ValueError for oversize input."""
    payload = json.dumps(data, default=str)
    if len(payload.encode()) > MAX_INPUT:
        raise ValueError(f"input is larger than {MAX_INPUT // 1000} KB")
    jobs = root / "jobs"
    (root / "results").mkdir(parents=True, exist_ok=True)
    jobs.mkdir(parents=True, exist_ok=True)
    job_id = uuid.uuid4().hex
    staging = jobs / f".tmp-{job_id}"
    staging.mkdir()
    (staging / "job.json").write_text(
        json.dumps(
            {"id": job_id, "code": code, "input": json.loads(payload), "timeout": timeout},
        ),
        encoding="utf-8",
    )
    os.replace(staging, jobs / job_id)  # appears atomically for the runner
    return job_id


def collect(root: Path, job_id: str) -> dict[str, Any] | None:
    path = root / "results" / f"{job_id}.json"
    try:
        if path.stat().st_size > MAX_OUTPUT * 2 + 8192:
            path.unlink(missing_ok=True)
            return {"status": "error", "error": "result file too large"}
        res = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return {"status": "error", "error": "unreadable result"}
    path.unlink(missing_ok=True)
    if not isinstance(res, dict) or res.get("job_id") != job_id:
        return {"status": "error", "error": "result does not belong to this job"}
    return res


def withdraw(root: Path, job_id: str) -> None:
    shutil.rmtree(root / "jobs" / job_id, ignore_errors=True)
    with contextlib.suppress(OSError):
        (root / "results" / f"{job_id}.json").unlink(missing_ok=True)


async def run_code(code: str, data: Any, seconds: int = DEFAULT_TIMEOUT) -> dict[str, Any]:
    """Hand a code step to the sandbox runner and wait for its result."""
    import asyncio

    timeout = seconds

    root = sandbox_dir()
    st = status(root)
    if not st["available"] or root is None:
        raise SandboxUnavailable(f"sandbox runner not available: {st['reason']}")
    errors = check_code(code)
    if errors:
        raise SandboxFailed("code refused: " + "; ".join(errors))
    timeout = max(1, min(int(timeout), MAX_TIMEOUT))
    job_id = await asyncio.to_thread(submit, root, code, data, timeout)
    deadline = time.monotonic() + timeout + 10  # queueing and start-up
    try:
        while time.monotonic() < deadline:
            res = await asyncio.to_thread(collect, root, job_id)
            if res is not None:
                if res.get("status") != "ok":
                    raise SandboxFailed(f"{res.get('status')}: {res.get('error') or ''}"[:500])
                return {"result": res.get("output"), "duration_ms": res.get("duration_ms")}
            await asyncio.sleep(0.2)
    finally:
        await asyncio.to_thread(withdraw, root, job_id)
    raise SandboxFailed("the sandbox runner did not answer in time")


# --------------------------------------------------------------------------- runner


@dataclass(frozen=True)
class Limits:
    cpu_seconds: int = MAX_TIMEOUT
    memory_bytes: int = 512 * 1024 * 1024
    file_bytes: int = MAX_OUTPUT * 4
    open_files: int = 64
    max_output: int = MAX_OUTPUT


# Runs in the child (python -I -S -B -c BOOTSTRAP <workdir>). Standard library only.
BOOTSTRAP = r"""
import json, os, sys
root = os.path.normcase(os.path.realpath(sys.argv[1]))
src = open(os.path.join(root, "skill.py"), encoding="utf-8").read()
data = json.loads(sys.stdin.read() or "null")
reads = tuple({os.path.normcase(os.path.realpath(p)) for p in
               (sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix,
                os.path.dirname(os.__file__)) if p})
DENY = ("socket.", "subprocess.", "os.system", "os.exec", "os.posix_spawn", "os.spawn",
        "os.fork", "os.kill", "os.killpg", "os.startfile", "ctypes.", "winreg.", "pty.",
        "sys.addaudithook", "os.add_dll_directory", "sys.remote_exec", "webbrowser.",
        "os.listdrives", "os.listmounts", "os.listvolumes")
BAD_MODULES = {"ctypes", "_ctypes", "socket", "_socket", "ssl", "_ssl", "subprocess",
               "_posixsubprocess", "multiprocessing", "_multiprocessing", "pty", "fcntl",
               "mmap", "resource", "signal", "winreg", "_winapi", "msvcrt", "nt", "posix"}
PATH_EVENTS = {"os.listdir", "os.scandir", "os.remove", "os.rename", "os.rmdir", "os.mkdir",
               "os.chmod", "os.chown", "os.symlink", "os.link", "os.truncate", "os.utime",
               "os.chdir", "shutil.copyfile", "shutil.copytree", "shutil.rmtree",
               "shutil.move", "os.walk", "glob.glob", "os.setxattr", "os.removexattr",
               "os.getxattr", "os.listxattr", "os.chflags", "os.fwalk", "shutil.chown",
               "shutil.make_archive", "shutil.unpack_archive"}
busy = [False]
def inside(p, bases):
    try:
        p = os.path.normcase(os.path.realpath(os.fsdecode(p)))
    except Exception:
        return False
    return any(p == b or p.startswith(b + os.sep) for b in bases)
def hook(event, args):
    if busy[0]:
        return
    busy[0] = True
    try:
        if event.startswith(DENY):
            raise PermissionError("sandbox: " + event + " is not allowed")
        if event == "import" and str(args[0]).split(".")[0] in BAD_MODULES:
            raise PermissionError("sandbox: import of " + str(args[0]) + " is not allowed")
        if event == "open":
            path, mode, flags = (list(args) + [None, None, None])[:3]
            if path is None or isinstance(path, int):
                return
            writing = any(c in str(mode or "") for c in "wax+") or bool(
                (flags or 0) & (os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_TRUNC))
            if inside(path, (root,)) or (not writing and inside(path, reads)):
                return
            raise PermissionError("sandbox: file access outside the job directory")
        if event in PATH_EVENTS:
            for a in args[:2]:
                if isinstance(a, (str, bytes, os.PathLike)) and not inside(a, (root,)):
                    raise PermissionError("sandbox: file access outside the job directory")
    finally:
        busy[0] = False
# File metadata calls raise no audit event (os.stat, os.lstat, os.access, os.statvfs,
# os.readlink, os.pathconf and the os.path checks built on them), so they are wrapped:
# metadata of the job directory and the read-only standard library only.
def guard(fn):
    def wrapped(*a, **kw):
        path = a[0] if a else kw.get("path", ".")
        if not busy[0] and not isinstance(path, int):
            busy[0] = True
            try:
                ok = kw.get("dir_fd") is None and (inside(path, (root,)) or inside(path, reads))
            finally:
                busy[0] = False
            if not ok:
                raise PermissionError("sandbox: file access outside the job directory")
        return fn(*a, **kw)
    return wrapped
for mod, names in ((os, ("stat", "lstat", "access", "statvfs", "readlink", "pathconf")),
                   (os.path, ("exists", "lexists", "isfile", "isdir", "islink", "isjunction",
                              "ismount", "isdevdrive", "getsize", "getmtime", "getatime",
                              "getctime", "samefile", "realpath"))):
    for n in names:
        if hasattr(mod, n):
            setattr(mod, n, guard(getattr(mod, n)))
real_stdout = sys.stdout
sys.addaudithook(hook)
scope = {"__name__": "__main__", "INPUT": data, "RESULT": None}
sys.stdout = sys.stderr
exec(compile(src, "skill.py", "exec"), scope)
sys.stdout = real_stdout
real_stdout.write(json.dumps(scope.get("RESULT"), default=str))
real_stdout.flush()
"""


def _preexec(limits: Limits, timeout: int) -> Any:
    try:
        import resource
    except ImportError:  # Windows: no rlimits (tests); the runner itself runs on Linux
        return None

    def apply() -> None:
        cpu = min(limits.cpu_seconds, timeout + 1)
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        resource.setrlimit(resource.RLIMIT_AS, (limits.memory_bytes, limits.memory_bytes))
        resource.setrlimit(resource.RLIMIT_FSIZE, (limits.file_bytes, limits.file_bytes))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_NOFILE, (limits.open_files, limits.open_files))

    return apply


def rlimits_supported() -> bool:
    try:
        import resource  # noqa: F401
    except ImportError:
        return False
    return True


def _env() -> dict[str, str]:
    env = {"PATH": os.defpath, "LANG": "C.UTF-8", "PYTHONIOENCODING": "utf-8"}
    if os.name == "nt" and os.environ.get("SYSTEMROOT"):
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]  # Python cannot start without it
    return env


def _kill(p: subprocess.Popen[bytes]) -> None:
    if os.name != "nt":
        import signal

        with contextlib.suppress(OSError):
            os.killpg(p.pid, signal.SIGKILL)
    with contextlib.suppress(OSError):
        p.kill()


def execute_job(
    job: dict[str, Any], *, limits: Limits | None = None, tmp_root: str | None = None
) -> dict[str, Any]:
    """Run one job in a child process; never raises. Returns the result document."""
    limits = limits or Limits()
    job_id = str(job.get("id") or "")
    started = time.monotonic()

    def done(status: str, **extra: Any) -> dict[str, Any]:
        return {
            "job_id": job_id,
            "status": status,
            "duration_ms": int((time.monotonic() - started) * 1000),
            **extra,
        }

    code = job.get("code")
    errors = check_code(code)
    if errors:
        return done("refused", error="; ".join(errors)[:1000])
    try:
        timeout = max(1, min(int(job.get("timeout") or DEFAULT_TIMEOUT), MAX_TIMEOUT))
        stdin = json.dumps(job.get("input"), default=str).encode()
    except (TypeError, ValueError):
        return done("refused", error="invalid job")
    if len(stdin) > MAX_INPUT:
        return done("refused", error="input too large")
    with tempfile.TemporaryDirectory(prefix="vx-job-", dir=tmp_root) as wd:
        Path(wd, "skill.py").write_text(str(code), encoding="utf-8")
        out_path, err_path = Path(wd, ".stdout"), Path(wd, ".stderr")
        kwargs: dict[str, Any] = {}
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP  # type: ignore[attr-defined]
        else:
            kwargs["start_new_session"] = True
            kwargs["preexec_fn"] = _preexec(limits, timeout)
        with out_path.open("wb") as out, err_path.open("wb") as err:
            try:
                p = subprocess.Popen(  # noqa: S603 - fixed argv, code is data for BOOTSTRAP
                    [sys.executable, "-I", "-S", "-B", "-c", BOOTSTRAP, wd],
                    stdin=subprocess.PIPE,
                    stdout=out,
                    stderr=err,
                    cwd=wd,
                    env=_env(),
                    close_fds=True,
                    **kwargs,
                )
            except OSError as exc:
                return done("error", error=f"could not start the interpreter: {exc}"[:300])
            try:
                p.communicate(input=stdin, timeout=timeout)
            except subprocess.TimeoutExpired:
                _kill(p)
                p.wait()
                return done("timeout", error=f"exceeded {timeout} s")
        err_text = err_path.read_bytes()[-2000:].decode("utf-8", "replace")
        if p.returncode != 0:
            last = err_text.strip().splitlines()[-1:] or [f"exit code {p.returncode}"]
            return done("error", error=last[0][:500], stderr=err_text)
        if out_path.stat().st_size > limits.max_output:
            return done("output_too_large", error=f"stdout exceeds {limits.max_output} bytes")
        try:
            output = json.loads(out_path.read_bytes().decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return done("bad_output", error="stdout is not JSON")
        if not isinstance(output, dict):
            output = {"value": output}
        return done("ok", output=output, stderr=err_text[-1000:] or None)


def _heartbeat(root: Path, limits: Limits) -> None:
    from vexora import __version__

    _write_json_atomic(
        root / "heartbeat.json",
        {
            "ts": time.time(),
            "pid": os.getpid(),
            "version": __version__,
            "python": sys.version.split()[0],
            "rlimits": rlimits_supported(),
            "limits": {
                "cpu_seconds": limits.cpu_seconds,
                "memory_mb": limits.memory_bytes // (1024 * 1024),
                "max_output_bytes": limits.max_output,
                "max_timeout_s": MAX_TIMEOUT,
            },
        },
    )


def _cleanup(root: Path) -> None:
    now = time.time()
    for d in (root / "jobs", root / "results"):
        for p in d.iterdir() if d.exists() else []:
            with contextlib.suppress(OSError):
                if now - p.stat().st_mtime > STALE_AFTER:
                    shutil.rmtree(p, ignore_errors=True) if p.is_dir() else p.unlink()


def claim(root: Path) -> dict[str, Any] | None:
    """Take the oldest pending job off the shared directory (returns it, or None)."""
    jobs = root / "jobs"
    pending = sorted(
        (p for p in jobs.iterdir() if p.is_dir() and not p.name.startswith(".")),
        key=lambda p: p.stat().st_mtime,
    )
    for p in pending:
        claimed = jobs / f".claimed-{p.name}"
        try:
            os.replace(p, claimed)
        except OSError:
            continue  # another runner took it
        try:
            f = claimed / "job.json"
            if f.stat().st_size > MAX_JOB_FILE:
                job: dict[str, Any] = {"id": p.name, "_error": "job file too large"}
            else:
                job = json.loads(f.read_text(encoding="utf-8"))
                if not isinstance(job, dict):
                    job = {"_error": "invalid job"}
        except (OSError, ValueError):
            job = {"_error": "unreadable job"}
        finally:
            shutil.rmtree(claimed, ignore_errors=True)  # nothing of it stays shared
        job["id"] = p.name
        return job
    return None


def run_runner(
    root: Path, *, limits: Limits | None = None, once: bool = False, stop: Any = None
) -> None:
    """Runner loop: heartbeat, claim one job at a time, execute, write the result.

    ``stop`` (a threading.Event, tests) ends the loop when set.
    """
    limits = limits or Limits()
    (root / "jobs").mkdir(parents=True, exist_ok=True)
    (root / "results").mkdir(parents=True, exist_ok=True)
    last_beat = last_clean = 0.0
    while stop is None or not stop.is_set():
        now = time.monotonic()
        if now - last_beat >= HEARTBEAT_EVERY:
            _heartbeat(root, limits)
            last_beat = now
        if now - last_clean >= 60:
            _cleanup(root)
            last_clean = now
        job = claim(root)
        if job is not None:
            if job.get("_error"):
                res = {"job_id": job["id"], "status": "refused", "error": job["_error"]}
            else:
                res = execute_job(job, limits=limits)
            _write_json_atomic(root / "results" / f"{job['id']}.json", res)
        if once:
            return
        if job is None:
            time.sleep(0.25)
