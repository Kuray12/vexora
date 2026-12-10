"""Unit tests: the code registry is internally consistent and matches the docs."""

from __future__ import annotations

from pathlib import Path

from vexora.core.rbac.registry import ALL_PERMISSION_CODES, PERMISSIONS, SUPER_ADMIN, SYSTEM_ROLES

DOC = Path(__file__).resolve().parents[3] / "docs" / "04-rbac-permission-matrix.md"
ABBREV = {
    "SA": "super_admin",
    "ADM": "administrator",
    "MGR": "soc_manager",
    "L1": "soc_analyst_l1",
    "L2": "soc_analyst_l2",
    "HUN": "threat_hunter",
    "IR": "incident_responder",
    "ENG": "security_engineer",
    "AUD": "auditor",
    "VIEW": "viewer",
}


def _parse_matrix() -> dict[str, set[str]]:
    lines = DOC.read_text(encoding="utf-8").splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.startswith("| Permission | SA |"))
    header = [c.strip() for c in lines[start].strip("|").split("|")]
    roles = [ABBREV[h] for h in header[1:]]
    result: dict[str, set[str]] = {r: set() for r in roles}
    for ln in lines[start + 2 :]:
        if not ln.startswith("|"):
            break
        cells = [c.strip() for c in ln.strip("|").split("|")]
        for role, cell in zip(roles, cells[1:], strict=True):
            if cell == "✓":
                result[role].add(cells[0])
    return result


def test_permission_codes_unique_and_well_formed() -> None:
    codes = [p.code for p in PERMISSIONS]
    assert len(codes) == len(set(codes))
    for c in codes:
        assert c.count(".") == 1 and c == c.lower()


def test_super_admin_has_everything() -> None:
    sa = next(r for r in SYSTEM_ROLES if r.key == SUPER_ADMIN)
    assert sa.permissions == ALL_PERMISSION_CODES


def test_every_role_grants_dashboard() -> None:
    for r in SYSTEM_ROLES:
        assert "dashboard.read" in r.permissions, r.key


def test_administrator_has_no_soc_data_access() -> None:
    adm = next(r for r in SYSTEM_ROLES if r.key == "administrator")
    for prefix in ("alerts.", "incidents.", "investigation.", "response."):
        assert not any(p.startswith(prefix) for p in adm.permissions)


def test_docs_matrix_matches_registry() -> None:
    documented = _parse_matrix()
    for role in SYSTEM_ROLES:
        assert documented[role.key] == set(role.permissions), (
            f"{role.key}: doc-only={sorted(documented[role.key] - role.permissions)} "
            f"code-only={sorted(role.permissions - documented[role.key])}"
        )


def test_docs_permission_table_lists_every_code() -> None:
    text = DOC.read_text(encoding="utf-8")
    for code in ALL_PERMISSION_CODES:
        assert f"| `{code}` |" in text, code
