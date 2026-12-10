"""Who an AI call is made for, recorded on every invocation (token usage per user).

Set once per request by the authentication dependency, and by background jobs that act for
a user (investigation analysis, scheduled agent tasks, Telegram questions). Unset means the
call was made by automation (alert triage, orchestration) and is attributed to no user.
"""

from __future__ import annotations

import uuid
from contextvars import ContextVar

current_user: ContextVar[uuid.UUID | None] = ContextVar("vexora_ai_user", default=None)


def acting_for(user_id: uuid.UUID | None) -> None:
    current_user.set(user_id)
