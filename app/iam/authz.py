"""Effective permissions, FastAPI dependencies and the permission cache.

Public surface:
- DataScope / widest_scope: data-scope enum and the fixed merge rule
  (org > site > self, by explicit rank, never by string ordering)
- AuthzService.effective_permissions(user_id, site_id)
- require_permission / require_any / require_all FastAPI dependencies
- build_probe_router: test-only probe endpoints, one per permission code

The permission cache key is authz:perm:{user_id}:{site_id}:{token_version}
with a 300 second TTL. A cache failure never fails the request: the service
logs a warning and reads the role source directly.
"""
from __future__ import annotations

import json
import logging
import os
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import TYPE_CHECKING, Callable, Iterable, Mapping, Protocol

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.responses import JSONResponse

if TYPE_CHECKING:
    from .role_source import AuthzStore, Grant

logger = logging.getLogger("app.iam.authz")

AUTHZ_CACHE_TTL_SECONDS = 300


class DataScope(str, Enum):
    """Data range attached to a permission grant."""

    ORG = "org"
    SITE = "site"
    SELF = "self"


_SCOPE_RANK: dict[DataScope, int] = {DataScope.SELF: 1, DataScope.SITE: 2, DataScope.ORG: 3}


def scope_rank(scope: DataScope) -> int:
    """Explicit rank: org is widest, then site, then self."""
    return _SCOPE_RANK[DataScope(scope)]


def widest_scope(*scopes: DataScope) -> DataScope:
    if not scopes:
        raise ValueError("widest_scope requires at least one scope")
    return max(scopes, key=scope_rank)


def merge_grants(grants: Iterable["Grant"]) -> dict[str, DataScope]:
    """Merge grants for one user/site, keeping the widest scope per code."""
    merged: dict[str, DataScope] = {}
    for grant in grants:
        scope = DataScope(grant.data_scope)
        current = merged.get(grant.permission_code)
        merged[grant.permission_code] = scope if current is None else widest_scope(current, scope)
    return merged


def permission_cache_key(user_id: int, site_id: int, token_version: int) -> str:
    return f"authz:perm:{int(user_id)}:{int(site_id)}:{int(token_version)}"


def encode_permissions(permissions: Mapping[str, DataScope]) -> str:
    payload = {code: scope.value for code, scope in permissions.items()}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def decode_permissions(payload: str) -> dict[str, DataScope]:
    data = json.loads(payload)
    if not isinstance(data, dict):
        raise ValueError("cached permission payload is not an object")
    return {str(code): DataScope(str(scope)) for code, scope in data.items()}


class PermissionCache(Protocol):
    def get(self, key: str) -> str | None:
        ...

    def setex(self, key: str, ttl: int, value: str) -> None:
        ...


class MemoryPermissionCache:
    """Small TTL cache used when no Redis URL is configured."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._data: dict[str, tuple[float, str]] = {}

    def get(self, key: str) -> str | None:
        item = self._data.get(key)
        if item is None:
            return None
        expires_at, value = item
        if expires_at <= self._clock():
            self._data.pop(key, None)
            return None
        return value

    def setex(self, key: str, ttl: int, value: str) -> None:
        self._data[key] = (self._clock() + ttl, value)

    def delete(self, key: str) -> None:
        self._data.pop(key, None)

    def clear(self) -> None:
        self._data.clear()


class RedisPermissionCache:
    """Thin redis-py adapter; failures are surfaced to AuthzService."""

    def __init__(self, client: object) -> None:
        self._client = client

    @classmethod
    def from_url(cls, url: str) -> "RedisPermissionCache":
        import redis

        client = redis.Redis.from_url(
            url,
            decode_responses=True,
            socket_connect_timeout=0.2,
            socket_timeout=0.2,
        )
        return cls(client)

    def get(self, key: str) -> str | None:
        return self._client.get(key)  # type: ignore[attr-defined,no-any-return]

    def setex(self, key: str, ttl: int, value: str) -> None:
        self._client.setex(key, ttl, value)  # type: ignore[attr-defined]


def build_default_cache(redis_url: str | None = None) -> PermissionCache:
    """Build the Redis cache when REDIS_URL is set, else the in-process TTL cache."""
    url = redis_url if redis_url is not None else os.getenv("REDIS_URL", "")
    if url:
        try:
            return RedisPermissionCache.from_url(url)
        except Exception as exc:  # pragma: no cover - depends on local redis client setup
            logger.warning("authz redis client setup failed (%s); using in-process cache", exc)
    return MemoryPermissionCache()


@dataclass(frozen=True)
class Principal:
    """Authenticated caller. The demo resolves it from stub headers; a real
    deployment replaces current_principal with JWT decoding."""

    user_id: int
    org_id: int
    site_id: int
    token_version: int


@dataclass(frozen=True)
class AuthzContext:
    user_id: int
    org_id: int
    site_id: int
    permission: str
    data_scope: DataScope


class AuthenticationRequired(Exception):
    """No valid principal on the request; rendered as a bare 401."""


class PermissionDenied(Exception):
    """Missing permission; rendered as a two-key 403 body."""

    def __init__(self, permission: str) -> None:
        super().__init__(permission)
        self.permission = permission


class AuthzService:
    """Computes effective permissions and serves them from two cache layers.

    The shared layer is Redis (or the in-process fallback) keyed by user, site
    and token_version with a 300 second TTL. A small process-local memo of the
    same encoded payload sits in front of it so a warm check does not pay a
    network round trip; the memo has the same TTL and the same key, therefore
    token_version rotation invalidates both layers at once.
    """

    def __init__(
        self,
        store: "AuthzStore",
        cache: PermissionCache | None = None,
        *,
        ttl_seconds: int = AUTHZ_CACHE_TTL_SECONDS,
        now: Callable[[], datetime] | None = None,
        local_cache: bool = True,
    ) -> None:
        self.store = store
        self.cache = cache if cache is not None else MemoryPermissionCache()
        self.ttl_seconds = ttl_seconds
        self._now = now or (lambda: datetime.now(timezone.utc))
        self._local_enabled = local_cache
        self._local: dict[str, tuple[float, str]] = {}

    def now(self) -> datetime:
        return self._now()

    def effective_permissions(self, user_id: int, site_id: int) -> dict[str, DataScope]:
        """Effective permissions for one user at one site.

        Site-level grants are limited to the current site; org-level grants
        (site_id NULL) always apply. Revoked and expired grants are ignored.
        """
        user = self.store.get_user(int(user_id))
        if user is None:
            return {}
        key = permission_cache_key(user.id, site_id, user.token_version)
        local = self._local_get(key)
        if local is not None:
            try:
                return decode_permissions(local)
            except (ValueError, TypeError) as exc:
                logger.warning("authz local payload unreadable (%s); reading shared cache", exc)
                self._local.pop(key, None)
        cached = self._cache_get(key)
        if cached is not None:
            try:
                permissions = decode_permissions(cached)
            except (ValueError, TypeError) as exc:
                logger.warning("authz cache payload unreadable (%s); reading source", exc)
            else:
                self._local_set(key, cached)
                return permissions
        permissions = merge_grants(self.store.list_grants(user.id, int(site_id), self.now()))
        payload = encode_permissions(permissions)
        self._cache_set(key, payload)
        self._local_set(key, payload)
        return permissions

    def _local_get(self, key: str) -> str | None:
        if not self._local_enabled:
            return None
        item = self._local.get(key)
        if item is None:
            return None
        expires_at, payload = item
        if expires_at <= time.monotonic():
            self._local.pop(key, None)
            return None
        return payload

    def _local_set(self, key: str, payload: str) -> None:
        if not self._local_enabled:
            return
        if len(self._local) >= 4096:
            now = time.monotonic()
            for stale in [name for name, item in self._local.items() if item[0] <= now]:
                self._local.pop(stale, None)
            if len(self._local) >= 4096:
                self._local.clear()
        self._local[key] = (time.monotonic() + self.ttl_seconds, payload)

    def _cache_get(self, key: str) -> str | None:
        try:
            return self.cache.get(key)
        except Exception as exc:
            logger.warning("authz cache get failed (%s); falling back to source", exc)
            return None

    def _cache_set(self, key: str, payload: str) -> None:
        try:
            self.cache.setex(key, self.ttl_seconds, payload)
        except Exception as exc:
            logger.warning("authz cache set failed (%s); response served without cache", exc)


def get_authz_service(request: Request) -> AuthzService:
    service = getattr(request.app.state, "authz", None)
    if not isinstance(service, AuthzService):
        raise RuntimeError("app.state.authz must hold an AuthzService")
    return service


def current_principal(request: Request) -> Principal:
    """Resolve the caller from stub identity headers.

    Replace this function with JWT/session decoding in production; the rest
    of the module only depends on the Principal fields.
    """
    raw_user_id = request.headers.get("X-User-Id")
    raw_site_id = request.headers.get("X-Site-Id")
    if not raw_user_id or not raw_site_id:
        raise AuthenticationRequired()
    try:
        user_id = int(raw_user_id)
        site_id = int(raw_site_id)
    except ValueError:
        raise AuthenticationRequired() from None
    user = get_authz_service(request).store.get_user(user_id)
    if user is None or not user.is_active:
        raise AuthenticationRequired()
    return Principal(user_id=user.id, org_id=user.org_id, site_id=site_id, token_version=user.token_version)


TARGET_ID_PARAM_NAMES = ("member_id", "order_id", "invoice_id", "target_id", "id")


def resolve_target_id(request: Request) -> str | None:
    direct = request.query_params.get("target_id")
    if direct:
        return direct
    for name in TARGET_ID_PARAM_NAMES:
        value = request.path_params.get(name)
        if value not in (None, ""):
            return str(value)
    return None


def record_sensitive_use(
    service: AuthzService,
    principal: Principal,
    permission_code: str,
    request: Request,
) -> None:
    if not service.store.is_sensitive(permission_code):
        return
    try:
        service.store.record_auth_event(
            user_id=principal.user_id,
            permission_code=permission_code,
            path=request.url.path,
            target_id=resolve_target_id(request),
            at=service.now(),
        )
    except Exception as exc:
        logger.warning("failed to record auth event for %s: %s", permission_code, exc)


def require_permission(permission_code: str):
    """Dependency factory: the caller must own exactly this permission."""

    def dependency(request: Request, principal: Principal = Depends(current_principal)) -> AuthzContext:
        service = get_authz_service(request)
        permissions = service.effective_permissions(principal.user_id, principal.site_id)
        scope = permissions.get(permission_code)
        if scope is None:
            raise PermissionDenied(permission_code)
        record_sensitive_use(service, principal, permission_code, request)
        return AuthzContext(
            user_id=principal.user_id,
            org_id=principal.org_id,
            site_id=principal.site_id,
            permission=permission_code,
            data_scope=scope,
        )

    return dependency


def require_any(*permission_codes: str):
    """Dependency factory: at least one of the listed permissions."""
    if not permission_codes:
        raise ValueError("require_any needs at least one permission code")
    codes = tuple(permission_codes)

    def dependency(request: Request, principal: Principal = Depends(current_principal)) -> AuthzContext:
        service = get_authz_service(request)
        permissions = service.effective_permissions(principal.user_id, principal.site_id)
        matches = [(code, permissions[code]) for code in codes if code in permissions]
        if not matches:
            raise PermissionDenied("|".join(codes))
        matched_code, matched_scope = max(matches, key=lambda item: scope_rank(item[1]))
        record_sensitive_use(service, principal, matched_code, request)
        return AuthzContext(
            user_id=principal.user_id,
            org_id=principal.org_id,
            site_id=principal.site_id,
            permission=matched_code,
            data_scope=matched_scope,
        )

    return dependency


def require_all(*permission_codes: str):
    """Dependency factory: every listed permission.

    The returned context carries the narrowest scope of the required set
    (conservative) and a comma-joined permission list.
    """
    if not permission_codes:
        raise ValueError("require_all needs at least one permission code")
    codes = tuple(permission_codes)

    def dependency(request: Request, principal: Principal = Depends(current_principal)) -> AuthzContext:
        service = get_authz_service(request)
        permissions = service.effective_permissions(principal.user_id, principal.site_id)
        missing = [code for code in codes if code not in permissions]
        if missing:
            raise PermissionDenied(missing[0])
        for code in codes:
            record_sensitive_use(service, principal, code, request)
        narrowest = min((permissions[code] for code in codes), key=scope_rank)
        return AuthzContext(
            user_id=principal.user_id,
            org_id=principal.org_id,
            site_id=principal.site_id,
            permission=",".join(codes),
            data_scope=narrowest,
        )

    return dependency


def install_exception_handlers(app: FastAPI) -> None:
    """Render 401/403 with the exact bodies required by the contract."""

    @app.exception_handler(PermissionDenied)
    async def handle_permission_denied(_request: Request, exc: PermissionDenied) -> JSONResponse:
        return JSONResponse(
            status_code=403,
            content={"error": "permission_denied", "permission": exc.permission},
        )

    @app.exception_handler(AuthenticationRequired)
    async def handle_authentication_required(_request: Request, _exc: AuthenticationRequired) -> JSONResponse:
        return JSONResponse(
            status_code=401,
            content={"error": "unauthenticated"},
            headers={"WWW-Authenticate": "Bearer"},
        )


def build_probe_router(service: AuthzService) -> APIRouter:
    """One GET /__probe__/{code} route per permission code in the catalog.

    The application factory includes this router only when APP_ENV=test.
    """
    router = APIRouter()
    for code in service.store.list_permission_codes():
        router.add_api_route(
            f"/__probe__/{code}",
            _make_probe_endpoint(code),
            methods=["GET"],
            name=f"probe:{code}",
            summary=f"Permission probe for {code}",
        )
    return router


def _make_probe_endpoint(permission_code: str):
    def endpoint(ctx: AuthzContext = Depends(require_permission(permission_code))) -> dict[str, object]:
        return {"ok": True, "data_scope": ctx.data_scope.value}

    endpoint.__name__ = "probe_" + re.sub(r"[^0-9a-zA-Z]+", "_", permission_code)
    return endpoint
