"""FastAPI application factory for the IAM authz demo.

Run with: uvicorn --factory app.main:create_app
The probe router is mounted only when APP_ENV=test (AC4).
"""
from __future__ import annotations

import os

from fastapi import Depends, FastAPI, Request

from .iam.authz import (
    AuthzService,
    PermissionCache,
    Principal,
    build_default_cache,
    build_probe_router,
    current_principal,
    install_exception_handlers,
)
from .iam.role_source import AuthzStore, demo_store


def create_app(
    store: AuthzStore | None = None,
    cache: PermissionCache | None = None,
    env: str | None = None,
) -> FastAPI:
    """Build the app; store/cache/env are injectable for tests and probes."""
    app_env = (env if env is not None else os.getenv("APP_ENV", "dev")).strip().lower()
    active_store = store if store is not None else demo_store()
    active_cache = cache if cache is not None else build_default_cache()
    service = AuthzService(active_store, active_cache)

    app = FastAPI(title="IAM effective permissions (order 2986)", version="1.0.0")
    app.state.authz = service
    app.state.app_env = app_env
    install_exception_handlers(app)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "app_env": app_env}

    @app.get("/api/iam/me/permissions")
    def my_permissions(request: Request, principal: Principal = Depends(current_principal)) -> dict[str, object]:
        permissions = request.app.state.authz.effective_permissions(principal.user_id, principal.site_id)
        return {
            "user_id": principal.user_id,
            "org_id": principal.org_id,
            "site_id": principal.site_id,
            "token_version": principal.token_version,
            "permissions": {code: scope.value for code, scope in sorted(permissions.items())},
        }

    if app_env == "test":
        app.include_router(build_probe_router(service))

    return app
