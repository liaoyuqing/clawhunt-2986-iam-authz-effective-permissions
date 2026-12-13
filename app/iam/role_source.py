"""Role and permission sources used by the authz service.

`InMemoryAuthzStore` is the default stub used by the demo app and the test
suite. `SqlAuthzStore` is the production adapter over the IAM tables
described in README.md (users / roles / user_roles / role_permissions /
permissions). Both implement the same small `AuthzStore` protocol, so the
authorization logic is independent of the storage backend.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
from typing import Protocol, Sequence

from sqlalchemy import or_, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker

from .models import AuthEvent, Permission, Role, RolePermission, User, UserRole


@dataclass(frozen=True)
class UserRecord:
    id: int
    org_id: int
    token_version: int
    is_active: bool = True


@dataclass(frozen=True)
class Grant:
    """One permission grant after joining user_roles, roles and role_permissions."""

    permission_code: str
    data_scope: str
    role_code: str
    site_id: int | None


class AuthzStore(Protocol):
    def get_user(self, user_id: int) -> UserRecord | None:
        ...

    def list_grants(self, user_id: int, site_id: int, now: datetime) -> list[Grant]:
        ...

    def is_sensitive(self, permission_code: str) -> bool:
        ...

    def record_auth_event(self, *, user_id: int, permission_code: str, path: str, target_id: str | None, at: datetime) -> None:
        ...

    def list_permission_codes(self) -> list[str]:
        ...


class InMemoryAuthzStore:
    """Stub store with the same filter semantics as the SQL adapter.

    It is used by the demo app, the pytest suite and the probe router, so a
    reviewer can run the whole contract without provisioning PostgreSQL.
    """

    def __init__(self) -> None:
        self.users: dict[int, UserRecord] = {}
        self.roles: dict[str, list[tuple[str, str]]] = {}
        self.assignments: list[tuple[int, str, int | None, datetime | None, datetime | None]] = []
        self.permissions: dict[str, bool] = {}
        self.auth_events: list[dict[str, object]] = []
        self.grant_queries = 0

    def add_user(self, user_id: int, org_id: int, token_version: int = 1, is_active: bool = True) -> None:
        self.users[user_id] = UserRecord(user_id, org_id, token_version, is_active)

    def add_permission(self, code: str, is_sensitive: bool = False) -> None:
        self.permissions[code] = is_sensitive

    def add_role(self, code: str, grants: Sequence[tuple[str, str]]) -> None:
        self.roles[code] = list(grants)
        for permission_code, _scope in grants:
            self.permissions.setdefault(permission_code, False)

    def assign(self, user_id: int, role_code: str, site_id: int | None = None, revoked_at: datetime | None = None, expires_at: datetime | None = None) -> None:
        if role_code not in self.roles:
            raise KeyError("unknown role: " + role_code)
        if user_id not in self.users:
            raise KeyError("unknown user: " + str(user_id))
        self.assignments.append((user_id, role_code, site_id, revoked_at, expires_at))

    def bump_token_version(self, user_id: int) -> int:
        user = self.users[user_id]
        updated = replace(user, token_version=user.token_version + 1)
        self.users[user_id] = updated
        return updated.token_version

    def get_user(self, user_id: int) -> UserRecord | None:
        return self.users.get(int(user_id))

    def list_grants(self, user_id: int, site_id: int, now: datetime) -> list[Grant]:
        self.grant_queries += 1
        grants: list[Grant] = []
        for assigned_user, role_code, assigned_site, revoked_at, expires_at in self.assignments:
            if assigned_user != user_id:
                continue
            if assigned_site is not None and assigned_site != site_id:
                continue
            if revoked_at is not None:
                continue
            if expires_at is not None and expires_at <= now:
                continue
            for permission_code, data_scope in self.roles[role_code]:
                grants.append(Grant(permission_code, data_scope, role_code, assigned_site))
        return grants

    def is_sensitive(self, permission_code: str) -> bool:
        return bool(self.permissions.get(permission_code, False))

    def record_auth_event(self, *, user_id: int, permission_code: str, path: str, target_id: str | None, at: datetime) -> None:
        self.auth_events.append(
            {
                "user_id": user_id,
                "event": "sensitive_permission_used",
                "permission_code": permission_code,
                "path": path,
                "target_id": target_id,
                "created_at": at,
            }
        )

    def list_permission_codes(self) -> list[str]:
        return sorted(self.permissions)


class SqlAuthzStore:
    """SQLAlchemy adapter over the upstream IAM tables.

    The SQL mirrors the filtering contract documented in README.md: only
    org-level grants (site_id IS NULL) plus grants for the current site, not
    revoked and not expired. token_version is read from users.token_version.
    """

    def __init__(self, engine: Engine) -> None:
        self._session_factory = sessionmaker(bind=engine, expire_on_commit=False, future=True)

    def get_user(self, user_id: int) -> UserRecord | None:
        with self._session_factory() as session:
            row = session.get(User, int(user_id))
            if row is None:
                return None
            return UserRecord(row.id, row.org_id, row.token_version, row.is_active)

    def list_grants(self, user_id: int, site_id: int, now: datetime) -> list[Grant]:
        statement = (
            select(RolePermission.permission_code, RolePermission.data_scope, Role.code, UserRole.site_id)
            .join(Role, Role.id == UserRole.role_id)
            .join(RolePermission, RolePermission.role_id == UserRole.role_id)
            .where(
                UserRole.user_id == int(user_id),
                or_(UserRole.site_id.is_(None), UserRole.site_id == int(site_id)),
                UserRole.revoked_at.is_(None),
                or_(UserRole.expires_at.is_(None), UserRole.expires_at > now),
            )
        )
        with self._session_factory() as session:
            rows = session.execute(statement).all()
        return [Grant(code, scope, role_code, assigned_site) for code, scope, role_code, assigned_site in rows]

    def is_sensitive(self, permission_code: str) -> bool:
        with self._session_factory() as session:
            row = session.get(Permission, permission_code)
            return bool(row is not None and row.is_sensitive)

    def record_auth_event(self, *, user_id: int, permission_code: str, path: str, target_id: str | None, at: datetime) -> None:
        with self._session_factory.begin() as session:
            session.add(
                AuthEvent(
                    user_id=int(user_id),
                    event="sensitive_permission_used",
                    permission_code=permission_code,
                    path=path,
                    target_id=target_id,
                    created_at=at,
                )
            )

    def list_permission_codes(self) -> list[str]:
        with self._session_factory() as session:
            return list(session.scalars(select(Permission.code).order_by(Permission.code)))


def demo_store() -> InMemoryAuthzStore:
    """Fictional demo data: user 1001, org 7, sites 11 and 12.

    At site 11 the user is a member manager (crm.member.write site) and also
    has a self-only grant for the same permission through another role, so
    the merged scope is site. At site 12 only org-level grants apply, which
    is the site-switch case from AC2.
    """
    store = InMemoryAuthzStore()
    store.add_user(1001, org_id=7, token_version=1)
    store.add_user(1002, org_id=7, token_version=1)
    store.add_permission("billing.invoice.read")
    store.add_permission("crm.member.read")
    store.add_permission("crm.member.write")
    store.add_permission("iam.role.manage", is_sensitive=True)
    store.add_role("org_auditor", [("crm.member.read", "org"), ("iam.role.manage", "org")])
    store.add_role("site_member_manager", [("crm.member.write", "site"), ("crm.member.read", "self")])
    store.add_role("site_member_self", [("crm.member.write", "self")])
    store.assign(1001, "org_auditor")
    store.assign(1001, "site_member_manager", site_id=11)
    store.assign(1001, "site_member_self", site_id=11)
    return store
