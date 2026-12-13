"""Shared fixtures: fictional users, roles and a fakeredis-backed cache."""
from __future__ import annotations

import sys
from pathlib import Path

import fakeredis
import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.iam.authz import AuthzService, RedisPermissionCache  # noqa: E402
from app.iam.role_source import InMemoryAuthzStore  # noqa: E402
from app.main import create_app  # noqa: E402


@pytest.fixture()
def store() -> InMemoryAuthzStore:
    instance = InMemoryAuthzStore()
    instance.add_user(101, org_id=1, token_version=3)
    instance.add_user(102, org_id=1, token_version=1)
    instance.add_permission("billing.invoice.read")
    instance.add_permission("crm.member.read")
    instance.add_permission("crm.member.write")
    instance.add_permission("iam.role.manage", is_sensitive=True)
    instance.add_role("org_admin", [("crm.member.read", "org"), ("iam.role.manage", "org")])
    instance.add_role(
        "site_member_manager",
        [("crm.member.write", "site"), ("crm.member.read", "self"), ("crm.member.export", "self")],
    )
    instance.add_role("site_member_self", [("crm.member.write", "self")])
    instance.assign(101, "org_admin")
    instance.assign(101, "site_member_manager", site_id=10)
    instance.assign(101, "site_member_self", site_id=10)
    return instance


@pytest.fixture()
def fake_redis():
    return fakeredis.FakeRedis(decode_responses=True)


@pytest.fixture()
def service(store: InMemoryAuthzStore, fake_redis) -> AuthzService:
    return AuthzService(store, RedisPermissionCache(fake_redis))


@pytest.fixture()
def client(store: InMemoryAuthzStore, fake_redis):
    app = create_app(store=store, cache=RedisPermissionCache(fake_redis), env="test")
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def auth_headers():
    def make(user_id: int = 101, site_id: int = 10) -> dict[str, str]:
        return {"X-User-Id": str(user_id), "X-Site-Id": str(site_id)}

    return make
