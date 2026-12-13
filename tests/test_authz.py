"""Contract tests for order 2986: AC1-AC4 plus cache, audit and SQL adapter."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

import pytest

from fastapi import Depends
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.iam.authz import (
    AuthzContext,
    AuthzService,
    DataScope,
    RedisPermissionCache,
    merge_grants,
    permission_cache_key,
    require_all,
    require_any,
    scope_rank,
    widest_scope,
)
from app.iam.models import AuthEvent, Base, Permission, Role, RolePermission, User, UserRole
from app.iam.role_source import Grant, InMemoryAuthzStore, SqlAuthzStore
from app.main import create_app


def test_ac1_missing_permission_returns_403_with_exact_two_keys(client, auth_headers):
    response = client.get("/__probe__/billing.invoice.read", headers=auth_headers(101, 10))
    assert response.status_code == 403
    body = response.json()
    assert set(body.keys()) == {"error", "permission"}
    assert body == {"error": "permission_denied", "permission": "billing.invoice.read"}


def test_ac2_site_switch_loses_site_role_but_keeps_org_role(client, auth_headers):
    at_site_a = client.get("/__probe__/crm.member.write", headers=auth_headers(101, 10))
    assert at_site_a.status_code == 200
    assert at_site_a.json() == {"ok": True, "data_scope": "site"}

    at_site_b = client.get("/__probe__/crm.member.write", headers=auth_headers(101, 20))
    assert at_site_b.status_code == 403
    assert at_site_b.json() == {"error": "permission_denied", "permission": "crm.member.write"}

    org_level = client.get("/__probe__/crm.member.read", headers=auth_headers(101, 20))
    assert org_level.status_code == 200
    assert org_level.json() == {"ok": True, "data_scope": "org"}


def test_ac3_scope_merge_keeps_widest_site_over_self(service):
    permissions = service.effective_permissions(101, 10)
    assert permissions["crm.member.write"] is DataScope.SITE
    assert permissions["crm.member.read"] is DataScope.ORG
    assert permissions["crm.member.export"] is DataScope.SELF


def test_ac4_probe_routes_mounted_only_in_test_env(store, fake_redis, auth_headers):
    prod_app = create_app(store=store, cache=RedisPermissionCache(fake_redis), env="prod")
    probe_paths = [route.path for route in prod_app.routes if route.path.startswith("/__probe__/")]
    assert probe_paths == []
    assert not any(path.startswith("/__probe__/") for path in prod_app.openapi()["paths"])
    with TestClient(prod_app) as prod_client:
        assert prod_client.get("/__probe__/crm.member.read", headers=auth_headers()).status_code == 404

    test_app = create_app(store=store, cache=RedisPermissionCache(fake_redis), env="test")
    with TestClient(test_app) as test_client:
        assert test_client.get("/__probe__/crm.member.read", headers=auth_headers()).status_code == 200


def test_unauthenticated_request_returns_bare_401(client):
    response = client.get("/api/iam/me/permissions")
    assert response.status_code == 401
    assert response.json() == {"error": "unauthenticated"}
    assert set(response.json().keys()) == {"error"}


def test_unknown_or_inactive_user_is_unauthenticated(client, auth_headers):
    assert client.get("/__probe__/crm.member.read", headers=auth_headers(999, 10)).status_code == 401


def test_me_permissions_returns_effective_map(client, auth_headers):
    response = client.get("/api/iam/me/permissions", headers=auth_headers(101, 10))
    assert response.status_code == 200
    body = response.json()
    assert body["user_id"] == 101
    assert body["org_id"] == 1
    assert body["site_id"] == 10
    assert body["token_version"] == 3
    assert body["permissions"] == {
        "crm.member.export": "self",
        "crm.member.read": "org",
        "crm.member.write": "site",
        "iam.role.manage": "org",
    }


def test_cache_key_ttl_and_single_source_query(service, store, fake_redis):
    first = service.effective_permissions(101, 10)
    second = service.effective_permissions(101, 10)
    assert first == second
    assert store.grant_queries == 1

    key = permission_cache_key(101, 10, 3)
    raw = fake_redis.get(key)
    assert raw is not None
    assert '"crm.member.write":"site"' in raw
    ttl = fake_redis.ttl(key)
    assert 0 < ttl <= 300


def test_token_version_change_uses_a_new_cache_key(service, store, fake_redis):
    service.effective_permissions(101, 10)
    assert store.grant_queries == 1
    new_version = store.bump_token_version(101)
    assert new_version == 4
    service.effective_permissions(101, 10)
    assert store.grant_queries == 2
    assert fake_redis.exists(permission_cache_key(101, 10, 4)) == 1


def test_empty_permission_set_is_cached_too(service, store):
    assert service.effective_permissions(102, 10) == {}
    assert service.effective_permissions(102, 10) == {}
    assert store.grant_queries == 1


def test_cache_failure_degrades_to_source(store, caplog):
    class BrokenCache:
        def get(self, key):
            raise ConnectionError("redis down")

        def setex(self, key, ttl, value):
            raise ConnectionError("redis down")

    service = AuthzService(store, BrokenCache(), local_cache=False)
    with caplog.at_level(logging.WARNING, logger="app.iam.authz"):
        first = service.effective_permissions(101, 10)
        second = service.effective_permissions(101, 10)
    assert first == second
    assert store.grant_queries == 2
    assert "falling back to source" in caplog.text


def test_local_hot_cache_avoids_repeated_shared_cache_reads(store, fake_redis):
    calls = {"get": 0, "setex": 0}

    class CountingCache:
        def get(self, key):
            calls["get"] += 1
            return fake_redis.get(key)

        def setex(self, key, ttl, value):
            calls["setex"] += 1
            fake_redis.setex(key, ttl, value)

    service = AuthzService(store, CountingCache())
    first = service.effective_permissions(101, 10)
    second = service.effective_permissions(101, 10)
    assert first == second
    assert calls == {"get": 1, "setex": 1}
    assert store.grant_queries == 1


def test_revoked_and_expired_assignments_are_ignored(store, fake_redis):
    now = datetime.now(timezone.utc)
    store.add_role("legacy_export", [("crm.member.export", "site")])
    store.add_role("temp_billing", [("billing.invoice.read", "site")])
    store.assign(101, "legacy_export", site_id=10, revoked_at=now - timedelta(days=1))
    store.assign(101, "temp_billing", site_id=10, expires_at=now - timedelta(hours=1))
    service = AuthzService(store, RedisPermissionCache(fake_redis))
    permissions = service.effective_permissions(101, 10)
    assert permissions["crm.member.export"] is DataScope.SELF
    assert "billing.invoice.read" not in permissions


def test_require_any_and_require_all_contract(store, fake_redis, auth_headers):
    app = create_app(store=store, cache=RedisPermissionCache(fake_redis), env="test")

    def any_endpoint(ctx: AuthzContext = Depends(require_any("missing.perm", "crm.member.read"))):
        return {"permission": ctx.permission, "data_scope": ctx.data_scope.value}

    def all_endpoint(ctx: AuthzContext = Depends(require_all("crm.member.read", "crm.member.write"))):
        return {"permission": ctx.permission, "data_scope": ctx.data_scope.value}

    app.add_api_route("/__test__/any", any_endpoint, methods=["GET"])
    app.add_api_route("/__test__/all", all_endpoint, methods=["GET"])

    with TestClient(app) as test_client:
        any_response = test_client.get("/__test__/any", headers=auth_headers(101, 20))
        assert any_response.status_code == 200
        assert any_response.json() == {"permission": "crm.member.read", "data_scope": "org"}

        all_allowed = test_client.get("/__test__/all", headers=auth_headers(101, 10))
        assert all_allowed.status_code == 200
        assert all_allowed.json()["data_scope"] == "site"

        all_denied = test_client.get("/__test__/all", headers=auth_headers(101, 20))
        assert all_denied.status_code == 403
        assert all_denied.json() == {"error": "permission_denied", "permission": "crm.member.write"}


def test_sensitive_permission_writes_auth_event(client, store, auth_headers):
    client.get("/__probe__/crm.member.read", headers=auth_headers(101, 10))
    assert store.auth_events == []

    response = client.get(
        "/__probe__/iam.role.manage",
        params={"target_id": "77"},
        headers=auth_headers(101, 10),
    )
    assert response.status_code == 200
    assert len(store.auth_events) == 1
    event = store.auth_events[0]
    assert event["user_id"] == 101
    assert event["event"] == "sensitive_permission_used"
    assert event["permission_code"] == "iam.role.manage"
    assert event["path"] == "/__probe__/iam.role.manage"
    assert event["target_id"] == "77"
    assert isinstance(event["created_at"], datetime)


def test_scope_rank_is_explicit_not_alphabetical():
    assert scope_rank(DataScope.ORG) > scope_rank(DataScope.SITE) > scope_rank(DataScope.SELF)
    assert widest_scope(DataScope.SELF, DataScope.SITE) is DataScope.SITE
    assert widest_scope(DataScope.SITE, DataScope.ORG) is DataScope.ORG


def test_sql_store_applies_join_filters_and_sensitivity():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    now = datetime.now(timezone.utc)

    with Session(engine) as session:
        session.add(User(id=201, org_id=9, token_version=2, is_active=True))
        session.add_all(
            [
                Permission(code="crm.member.read", is_sensitive=False),
                Permission(code="crm.member.write", is_sensitive=False),
                Permission(code="crm.member.export", is_sensitive=False),
                Permission(code="billing.invoice.read", is_sensitive=False),
                Permission(code="iam.role.manage", is_sensitive=True),
                Role(id=1, org_id=9, code="org_admin"),
                Role(id=2, org_id=9, code="site_manager"),
                Role(id=3, org_id=9, code="site_self"),
                Role(id=4, org_id=9, code="revoked_export"),
                Role(id=5, org_id=9, code="expired_billing"),
                RolePermission(role_id=1, permission_code="crm.member.read", data_scope="org"),
                RolePermission(role_id=1, permission_code="iam.role.manage", data_scope="org"),
                RolePermission(role_id=2, permission_code="crm.member.write", data_scope="site"),
                RolePermission(role_id=3, permission_code="crm.member.write", data_scope="self"),
                RolePermission(role_id=4, permission_code="crm.member.export", data_scope="site"),
                RolePermission(role_id=5, permission_code="billing.invoice.read", data_scope="site"),
                UserRole(user_id=201, role_id=1, site_id=None),
                UserRole(user_id=201, role_id=2, site_id=10),
                UserRole(user_id=201, role_id=3, site_id=10),
                UserRole(user_id=201, role_id=4, site_id=10, revoked_at=now - timedelta(days=1)),
                UserRole(user_id=201, role_id=5, site_id=10, expires_at=now - timedelta(hours=1)),
            ]
        )
        session.commit()

    store = SqlAuthzStore(engine)
    merged = merge_grants(store.list_grants(201, 10, now))
    assert merged == {
        "crm.member.read": DataScope.ORG,
        "crm.member.write": DataScope.SITE,
        "iam.role.manage": DataScope.ORG,
    }
    assert store.is_sensitive("iam.role.manage") is True
    assert store.is_sensitive("crm.member.write") is False
    assert store.list_permission_codes() == [
        "billing.invoice.read",
        "crm.member.export",
        "crm.member.read",
        "crm.member.write",
        "iam.role.manage",
    ]

    store.record_auth_event(
        user_id=201,
        permission_code="iam.role.manage",
        path="/api/iam/roles/5",
        target_id="5",
        at=now,
    )
    with Session(engine) as session:
        events = list(session.scalars(select(AuthEvent)))
    assert len(events) == 1
    assert events[0].event == "sensitive_permission_used"
    assert events[0].target_id == "5"

@pytest.mark.parametrize(
    ("code", "site_id"),
    [
        ("billing.invoice.read", 10),
        ("crm.member.write", 20),
        ("crm.member.export", 20),
    ],
)
def test_ac1_denied_body_is_exactly_two_keys_for_several_codes(client, auth_headers, code, site_id):
    response = client.get(f"/__probe__/{code}", headers=auth_headers(101, site_id))
    assert response.status_code == 403
    assert response.json() == {"error": "permission_denied", "permission": code}
    assert set(response.json()) == {"error", "permission"}


def test_scope_merge_is_order_independent_across_all_pairs():
    pairs = [
        (DataScope.SELF, DataScope.SITE, DataScope.SITE),
        (DataScope.SITE, DataScope.SELF, DataScope.SITE),
        (DataScope.SELF, DataScope.ORG, DataScope.ORG),
        (DataScope.ORG, DataScope.SELF, DataScope.ORG),
        (DataScope.SITE, DataScope.ORG, DataScope.ORG),
        (DataScope.ORG, DataScope.SITE, DataScope.ORG),
    ]
    for first, second, expected in pairs:
        forward = merge_grants(
            [
                Grant("crm.member.read", first.value, "role_a", 10),
                Grant("crm.member.read", second.value, "role_b", 10),
            ]
        )
        backward = merge_grants(
            [
                Grant("crm.member.read", second.value, "role_b", 10),
                Grant("crm.member.read", first.value, "role_a", 10),
            ]
        )
        assert forward["crm.member.read"] is expected
        assert backward["crm.member.read"] is expected


def test_dev_environment_also_hides_probe_routes(store, fake_redis, auth_headers):
    dev_app = create_app(store=store, cache=RedisPermissionCache(fake_redis), env="dev")
    assert [route.path for route in dev_app.routes if route.path.startswith("/__probe__/")] == []
    with TestClient(dev_app) as dev_client:
        assert dev_client.get("/__probe__/crm.member.read", headers=auth_headers()).status_code == 404


def test_me_endpoint_matches_the_guard_permission_map(service, client, auth_headers):
    direct = service.effective_permissions(101, 10)
    body = client.get("/api/iam/me/permissions", headers=auth_headers(101, 10)).json()
    assert body["permissions"] == {code: scope.value for code, scope in sorted(direct.items())}
