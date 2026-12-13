"""Optional integration tests against the real PostgreSQL 16 and Redis.

Both tests are skipped unless PG16_URL / REDIS_URL are exported, so the
default suite stays hermetic. The PostgreSQL test builds its own schema and
drops it afterwards; the Redis test only touches the authz:perm: prefix.
"""
from __future__ import annotations

import os

import psycopg
import pytest
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.iam.authz import (
    AuthzService,
    DataScope,
    MemoryPermissionCache,
    RedisPermissionCache,
    permission_cache_key,
)
from app.iam.models import Base, Permission, Role, RolePermission, User, UserRole
from app.iam.role_source import InMemoryAuthzStore, SqlAuthzStore

PG16_URL = os.getenv("PG16_URL", "").strip()
REDIS_URL = os.getenv("REDIS_URL", "").strip()
SCHEMA = "iam_pytest_2986"


def connect_kwargs(url):
    return {
        "host": url.host,
        "port": url.port,
        "user": url.username,
        "password": url.password,
        "dbname": url.database,
        "connect_timeout": 15,
    }


@pytest.mark.skipif(not PG16_URL, reason="PG16_URL is not set")
def test_pg16_sql_adapter_merges_scopes_and_filters_grants():
    url = make_url(PG16_URL)
    admin = psycopg.connect(**connect_kwargs(url))
    admin.autocommit = True
    with admin.cursor() as cursor:
        cursor.execute(f'DROP SCHEMA IF EXISTS "{SCHEMA}" CASCADE')
        cursor.execute(f'CREATE SCHEMA "{SCHEMA}"')
    admin.close()

    engine = create_engine(url.set(query={**url.query, "options": f"-csearch_path={SCHEMA},public"}))
    try:
        # checkfirst=False: the inspector may resolve unqualified names against
        # the default schema, while our DDL follows search_path.
        Base.metadata.create_all(engine, checkfirst=False)
        with Session(engine) as session:
            session.add(User(id=601, org_id=3, token_version=1, is_active=True))
            session.add_all(
                [
                    Permission(code="crm.member.read", is_sensitive=False),
                    Permission(code="crm.member.write", is_sensitive=False),
                    Permission(code="iam.role.manage", is_sensitive=True),
                    Role(id=21, org_id=3, code="org_admin"),
                    Role(id=22, org_id=3, code="site_manager"),
                    Role(id=23, org_id=3, code="site_self"),
                    RolePermission(role_id=21, permission_code="crm.member.read", data_scope="org"),
                    RolePermission(role_id=21, permission_code="iam.role.manage", data_scope="org"),
                    RolePermission(role_id=22, permission_code="crm.member.write", data_scope="site"),
                    RolePermission(role_id=23, permission_code="crm.member.write", data_scope="self"),
                    UserRole(user_id=601, role_id=21, site_id=None),
                    UserRole(user_id=601, role_id=22, site_id=30),
                    UserRole(user_id=601, role_id=23, site_id=30),
                ]
            )
            session.commit()

        service = AuthzService(SqlAuthzStore(engine), MemoryPermissionCache())
        at_site = service.effective_permissions(601, 30)
        other_site = service.effective_permissions(601, 31)

        assert at_site["crm.member.write"] is DataScope.SITE
        assert at_site["crm.member.read"] is DataScope.ORG
        assert "crm.member.write" not in other_site
        assert other_site["crm.member.read"] is DataScope.ORG
    finally:
        engine.dispose()
        cleanup = psycopg.connect(**connect_kwargs(url))
        cleanup.autocommit = True
        with cleanup.cursor() as cursor:
            cursor.execute(f'DROP SCHEMA IF EXISTS "{SCHEMA}" CASCADE')
        cleanup.close()


@pytest.mark.skipif(not REDIS_URL, reason="REDIS_URL is not set")
def test_real_redis_cache_hit_and_ttl():
    import redis

    client = redis.Redis.from_url(REDIS_URL, decode_responses=True, socket_connect_timeout=6)
    for key in client.scan_iter("authz:perm:*"):
        client.delete(key)

    store = InMemoryAuthzStore()
    store.add_user(701, org_id=2, token_version=5)
    store.add_permission("crm.member.write")
    store.add_role("site_member_manager", [("crm.member.write", "site")])
    store.assign(701, "site_member_manager", site_id=40)

    try:
        service = AuthzService(store, RedisPermissionCache(client))
        assert service.effective_permissions(701, 40)["crm.member.write"] is DataScope.SITE
        key = permission_cache_key(701, 40, 5)
        assert 0 < client.ttl(key) <= 300
        store.grant_queries = 0
        for _ in range(200):
            service.effective_permissions(701, 40)
        assert store.grant_queries == 0
    finally:
        for found in client.scan_iter("authz:perm:*"):
            client.delete(found)
