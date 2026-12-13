#!/usr/bin/env python
"""Verify the authz contract on a real PostgreSQL 16 instance.

The script reads PG16_URL (SQLAlchemy URL) from the environment, creates a
dedicated schema, applies the Alembic migration, exercises the SQL adapter,
and drops the schema afterwards so a shared test database stays clean.

Usage:
    PG16_URL=<sqlalchemy-url> python scripts/run_pg16_checks.py

Exit code 0 only when every check passes. No credentials are printed.
"""
from __future__ import annotations

import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import psycopg  # noqa: E402
from sqlalchemy import create_engine, inspect, select  # noqa: E402
from sqlalchemy.engine import URL, make_url  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.iam.authz import AuthzService, DataScope, MemoryPermissionCache  # noqa: E402
from app.iam.models import AuthEvent, Permission, Role, RolePermission, User, UserRole  # noqa: E402
from app.iam.role_source import SqlAuthzStore  # noqa: E402

SCHEMA = "iam_authz_2986"


def connect_kwargs(url: URL) -> dict[str, object]:
    return {
        "host": url.host,
        "port": url.port,
        "user": url.username,
        "password": url.password,
        "dbname": url.database,
        "connect_timeout": 15,
    }


def with_search_path(url: URL) -> URL:
    query = dict(url.query)
    query["options"] = f"-csearch_path={SCHEMA},public"
    return url.set(query=query)


def run_migration(database_url: str) -> int:
    environment = dict(os.environ)
    environment["DATABASE_URL"] = database_url
    environment["PG_SCHEMA"] = SCHEMA
    completed = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=ROOT,
        env=environment,
        text=True,
        capture_output=True,
    )
    print(completed.stdout.strip())
    if completed.stderr.strip():
        print(completed.stderr.strip())
    return completed.returncode


def seed(engine) -> None:
    now = datetime.now(timezone.utc)
    with Session(engine) as session:
        session.add(User(id=501, org_id=9, token_version=2, is_active=True))
        session.add_all(
            [
                Permission(code="crm.member.read", is_sensitive=False),
                Permission(code="crm.member.write", is_sensitive=False),
                Permission(code="crm.member.export", is_sensitive=False),
                Permission(code="billing.invoice.read", is_sensitive=False),
                Permission(code="iam.role.manage", is_sensitive=True),
                Role(id=11, org_id=9, code="org_admin"),
                Role(id=12, org_id=9, code="site_manager"),
                Role(id=13, org_id=9, code="site_self"),
                Role(id=14, org_id=9, code="revoked_export"),
                Role(id=15, org_id=9, code="expired_billing"),
                RolePermission(role_id=11, permission_code="crm.member.read", data_scope="org"),
                RolePermission(role_id=11, permission_code="iam.role.manage", data_scope="org"),
                RolePermission(role_id=12, permission_code="crm.member.write", data_scope="site"),
                RolePermission(role_id=13, permission_code="crm.member.write", data_scope="self"),
                RolePermission(role_id=14, permission_code="crm.member.export", data_scope="site"),
                RolePermission(role_id=15, permission_code="billing.invoice.read", data_scope="site"),
                UserRole(user_id=501, role_id=11, site_id=None),
                UserRole(user_id=501, role_id=12, site_id=10),
                UserRole(user_id=501, role_id=13, site_id=10),
                UserRole(user_id=501, role_id=14, site_id=10, revoked_at=now - timedelta(days=1)),
                UserRole(user_id=501, role_id=15, site_id=10, expires_at=now - timedelta(hours=1)),
            ]
        )
        session.commit()


def main() -> int:
    raw_url = os.getenv("PG16_URL", "").strip()
    if not raw_url:
        print("PG16_CHECK=SKIP (PG16_URL is not set)")
        return 2
    url = make_url(raw_url)

    admin = psycopg.connect(**connect_kwargs(url))
    admin.autocommit = True
    with admin.cursor() as cursor:
        cursor.execute(f'DROP SCHEMA IF EXISTS "{SCHEMA}" CASCADE')
        cursor.execute(f'CREATE SCHEMA "{SCHEMA}"')
        cursor.execute("SELECT version()")
        version = str(cursor.fetchone()[0])
    admin.close()
    print("PG16_VERSION=" + version.split(" on ")[0])

    database_url = with_search_path(url).render_as_string(hide_password=False)
    failures: list[str] = []
    engine = create_engine(with_search_path(url), future=True)
    try:
        migration_exit = run_migration(database_url)
        print(f"PG16_ALEMBIC_EXIT={migration_exit}")
        if migration_exit != 0:
            failures.append("alembic upgrade failed")

        tables = sorted(inspect(engine).get_table_names(schema=SCHEMA))
        print("PG16_TABLES=" + ",".join(tables))
        if "auth_events" not in tables or "user_roles" not in tables:
            failures.append("migration did not create the expected tables")

        seed(engine)
        service = AuthzService(SqlAuthzStore(engine), MemoryPermissionCache())
        site_ten = service.effective_permissions(501, 10)
        site_twenty = service.effective_permissions(501, 20)
        print("PG16_AC3_WRITE_SCOPE=" + site_ten["crm.member.write"].value)
        print("PG16_AC3_READ_SCOPE=" + site_ten["crm.member.read"].value)
        print("PG16_AC2_SITE20_WRITE=" + ("granted" if "crm.member.write" in site_twenty else "denied"))
        print("PG16_AC2_SITE20_READ=" + site_twenty["crm.member.read"].value)
        print("PG16_REVOKED_GRANT=" + ("present" if "crm.member.export" in site_ten else "absent"))
        print("PG16_EXPIRED_GRANT=" + ("present" if "billing.invoice.read" in site_ten else "absent"))
        if site_ten["crm.member.write"] is not DataScope.SITE:
            failures.append("AC3 merge did not keep the wider site scope")
        if site_ten["crm.member.read"] is not DataScope.ORG:
            failures.append("org scope was not the widest for crm.member.read")
        if "crm.member.write" in site_twenty:
            failures.append("site role leaked into a different site")
        if "crm.member.export" in site_ten:
            failures.append("revoked assignment was applied")
        if "billing.invoice.read" in site_ten:
            failures.append("expired assignment was applied")

        store = SqlAuthzStore(engine)
        store.record_auth_event(
            user_id=501,
            permission_code="iam.role.manage",
            path="/api/iam/roles/7",
            target_id="7",
            at=datetime.now(timezone.utc),
        )
        with Session(engine) as session:
            events = list(session.scalars(select(AuthEvent)))
        print(f"PG16_AUTH_EVENT_ROWS={len(events)}")
        print("PG16_AUTH_EVENT_TARGET=" + str(events[0].target_id if events else ""))
        if len(events) != 1 or events[0].event != "sensitive_permission_used":
            failures.append("sensitive permission was not audited")
    finally:
        engine.dispose()
        cleanup = psycopg.connect(**connect_kwargs(url))
        cleanup.autocommit = True
        with cleanup.cursor() as cursor:
            cursor.execute(f'DROP SCHEMA IF EXISTS "{SCHEMA}" CASCADE')
        cleanup.close()
        print("PG16_CLEANUP=ok")

    if failures:
        print("PG16_CHECK=FAIL " + "; ".join(failures))
        return 1
    print("PG16_CHECK=OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
