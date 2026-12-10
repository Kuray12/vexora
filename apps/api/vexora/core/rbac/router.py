from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.core.identity.deps import AuthContext, require_permission
from vexora.core.rbac import service
from vexora.core.rbac.models import Role
from vexora.core.rbac.registry import PERMISSIONS, PRIVILEGED_PERMISSION_CODES
from vexora.db.session import get_db

router = APIRouter(tags=["rbac"])
DB = Annotated[AsyncSession, Depends(get_db)]
_PHASE = {p.code: p.phase for p in PERMISSIONS}


class PermissionOut(BaseModel):
    code: str
    category: str
    description: str
    enforced_from_phase: int
    privileged: bool


class RoleOut(BaseModel):
    id: uuid.UUID
    key: str
    name: str
    description: str
    is_system: bool
    is_active: bool
    user_count: int
    permissions: list[str]
    created_at: datetime
    updated_at: datetime


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RoleCreate(_In):
    name: str = Field(min_length=2, max_length=100)
    description: str = Field(default="", max_length=500)
    permissions: list[str] = Field(default_factory=list, max_length=200)


class RoleUpdate(_In):
    name: str | None = Field(default=None, min_length=2, max_length=100)
    description: str | None = Field(default=None, max_length=500)
    permissions: list[str] | None = Field(default=None, max_length=200)
    is_active: bool | None = None


class RoleClone(_In):
    name: str = Field(min_length=2, max_length=100)
    description: str | None = Field(default=None, max_length=500)


def role_out(role: Role, user_count: int) -> RoleOut:
    return RoleOut(
        id=role.id,
        key=role.key,
        name=role.name,
        description=role.description,
        is_system=role.is_system,
        is_active=role.is_active,
        user_count=user_count,
        permissions=sorted(role.permission_codes),
        created_at=role.created_at,
        updated_at=role.updated_at,
    )


@router.get("/permissions", response_model=list[PermissionOut])
async def list_permissions(
    db: DB, _: AuthContext = Depends(require_permission("roles.read"))
) -> list[PermissionOut]:
    return [
        PermissionOut(
            code=p.code,
            category=p.category,
            description=p.description,
            enforced_from_phase=_PHASE.get(p.code, 0),
            privileged=p.code in PRIVILEGED_PERMISSION_CODES,
        )
        for p in await service.list_permissions(db)
    ]


@router.get("/roles", response_model=list[RoleOut])
async def list_roles(
    db: DB, _: AuthContext = Depends(require_permission("roles.read"))
) -> list[RoleOut]:
    return [role_out(r, n) for r, n in await service.list_roles(db)]


@router.get("/roles/{role_id}", response_model=RoleOut)
async def get_role(
    role_id: uuid.UUID, db: DB, _: AuthContext = Depends(require_permission("roles.read"))
) -> RoleOut:
    role = await service.get_role(db, role_id)
    return role_out(role, await service.role_user_count(db, role.id))


@router.post("/roles", response_model=RoleOut, status_code=status.HTTP_201_CREATED)
async def create_role(
    body: RoleCreate, db: DB, auth: AuthContext = Depends(require_permission("roles.manage"))
) -> RoleOut:
    role = await service.create_role(
        db, auth.actor, name=body.name, description=body.description, permissions=body.permissions
    )
    return role_out(role, 0)


@router.post("/roles/{role_id}/clone", response_model=RoleOut, status_code=status.HTTP_201_CREATED)
async def clone_role(
    role_id: uuid.UUID,
    body: RoleClone,
    db: DB,
    auth: AuthContext = Depends(require_permission("roles.manage")),
) -> RoleOut:
    src = await service.get_role(db, role_id)
    role = await service.create_role(
        db,
        auth.actor,
        name=body.name,
        description=body.description if body.description is not None else src.description,
        permissions=src.permission_codes,
        cloned_from=src,
    )
    return role_out(role, 0)


@router.patch("/roles/{role_id}", response_model=RoleOut)
async def update_role(
    role_id: uuid.UUID,
    body: RoleUpdate,
    db: DB,
    auth: AuthContext = Depends(require_permission("roles.manage")),
) -> RoleOut:
    role = await service.get_role(db, role_id)
    role = await service.update_role(
        db,
        auth.actor,
        role,
        name=body.name,
        description=body.description,
        permissions=body.permissions,
        is_active=body.is_active,
    )
    return role_out(role, await service.role_user_count(db, role.id))


@router.delete("/roles/{role_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_role(
    role_id: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("roles.manage"))
) -> None:
    await service.delete_role(db, auth.actor, await service.get_role(db, role_id))
