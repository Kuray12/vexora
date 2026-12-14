# 08: Running VEXORA in VS Code

Open the folder **`vexora-ai-cares-cit`** in VS Code (*File → Open Folder*). Everything runs from there: the run/debug configurations and tasks are in `.vscode/`.

## Prerequisites (once)

| Tool | Used for |
|---|---|
| Python 3.13 + [uv](https://docs.astral.sh/uv/) | backend (API, worker, tests) |
| Node.js 24 + pnpm | web app |
| Docker Desktop | PostgreSQL and Redis (the app itself runs on your machine) |
| VS Code extensions | VS Code offers the recommended ones (`.vscode/extensions.json`): Python, Debugpy, Ruff, ESLint, Tailwind, Playwright, Docker |

## First start

Run these from *Terminal → Run Task…* (or `Ctrl+Shift+P → Tasks: Run Task`):

1. **`env: create root .env (docker secrets)`** generates the passwords and the secret key. Skip it if `.env` already exists.
2. **`env: create apps/api/.env (local run)`** writes the API's local settings: the same secrets, with `127.0.0.1` addresses.
3. **`setup: install all dependencies`** runs `uv sync` and `pnpm install`.
4. **`vexora: prepare (database + migrations)`** starts PostgreSQL and Redis in Docker, applies the migrations, syncs roles and permissions, and imports the content (Sigma library, analytics, playbooks).
5. **`user: create Super Admin`** prompts for an e-mail, username and name, then prints a temporary password.

## Run / debug

*Run and Debug* panel (`Ctrl+Shift+D`):

| Configuration | What it starts |
|---|---|
| **VEXORA: API + Worker + Web** | Everything. Runs the *prepare* task first, then: the API on `127.0.0.1:8000` (auto-reload); the worker (orchestrator, detection rules, connector sync, playbooks, block expiry); and the web app on **http://localhost:3080** (proxies `/api` to the API) |
| API (FastAPI, auto-reload) | API only; `http://127.0.0.1:8000/api/docs` for the OpenAPI docs |
| Worker (orchestrator, detection, playbooks) | Background jobs only |
| Web (Next.js dev) | UI only |
| Backend tests (pytest) / current file | Test suite (uses the `<db>_test` database) |

Breakpoints work in the Python code (API and worker) and the browser devtools work for the web app.

## Docker and manual runs side by side

Both use the same database and secret key, so data stays readable either way. Only one of them can use the ports at a time:

- **Before a manual run:** task **`infra: stop docker api/worker/web/gateway (free ports)`**. PostgreSQL and Redis keep running.
- **Back to Docker:** stop the debug session, then task **`infra: start full docker stack`**. The UI is then on port 3080 through the gateway.

The manual mode has no gateway, so the API sees every client as `127.0.0.1`. That is fine for development, but never expose this mode on a shared network.

## Other tasks

- `test: backend (pytest)` and `test: e2e (Playwright, needs running stack)`.
- `lint: backend (ruff)` and `lint: web (tsc + eslint)`.
- `db: alembic upgrade`, `db: sync registry …` and `db: import content …` individually.

## Secrets

- `.env` and `apps/api/.env` are git-ignored and contain secrets. Never commit or share them.
- Connector credentials are entered in the UI only and stored encrypted with `VEXORA_SECRET_KEY`.
