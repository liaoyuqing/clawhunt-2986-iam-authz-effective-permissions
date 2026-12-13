#!/usr/bin/env python
"""Verify the permission cache against a real Redis server.

Reads REDIS_URL from the environment, writes and reads the authz cache key,
checks the 300 second TTL, measures warm cache-hit latency, and removes every
key it created (prefix authz:perm:). No credentials are printed.

Usage:
    REDIS_URL=<redis-url> python scripts/run_redis_checks.py
"""
from __future__ import annotations

import os
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import redis  # noqa: E402

from app.iam.authz import (  # noqa: E402
    AuthzService,
    DataScope,
    RedisPermissionCache,
    permission_cache_key,
)
from app.iam.role_source import demo_store  # noqa: E402

ITERATIONS = 1000


def main() -> int:
    url = os.getenv("REDIS_URL", "").strip()
    if not url:
        print("REDIS_CHECK=SKIP (REDIS_URL is not set)")
        return 2

    client = redis.Redis.from_url(url, decode_responses=True, socket_connect_timeout=6)
    server = client.info("server")
    print("REDIS_VERSION=" + str(server.get("redis_version")))

    for key in client.scan_iter("authz:perm:*"):
        client.delete(key)

    store = demo_store()
    service = AuthzService(store, RedisPermissionCache(client))
    first = service.effective_permissions(1001, 11)
    key = permission_cache_key(1001, 11, 1)
    ttl = client.ttl(key)
    payload = client.get(key) or ""
    print("REDIS_CACHE_KEY=" + key)
    print("REDIS_TTL_SECONDS=" + str(ttl))
    print("REDIS_PAYLOAD_WRITE_SCOPE=" + str("site" in payload))
    print("REDIS_FIRST_WRITE_SCOPE=" + first["crm.member.write"].value)

    network_started = time.perf_counter_ns()
    client.get(key)
    network_us = (time.perf_counter_ns() - network_started) / 1000.0
    print(f"REDIS_NETWORK_GET_US={network_us:.1f}")

    store.grant_queries = 0
    samples: list[int] = []
    for _ in range(ITERATIONS):
        started = time.perf_counter_ns()
        service.effective_permissions(1001, 11)
        samples.append(time.perf_counter_ns() - started)
    samples.sort()
    median_us = statistics.median(samples) / 1000.0
    p95_us = samples[int(ITERATIONS * 0.95) - 1] / 1000.0
    print(f"REDIS_SOURCE_QUERIES={store.grant_queries}")
    hit_queries = store.grant_queries
    print(f"REDIS_HIT_MEDIAN_US={median_us:.1f}")
    print(f"REDIS_HIT_P95_US={p95_us:.1f}")

    version = store.bump_token_version(1001)
    service.effective_permissions(1001, 11)
    print("REDIS_ROTATED_KEY_EXISTS=" + str(client.exists(permission_cache_key(1001, 11, version))))

    failures: list[str] = []
    if first["crm.member.write"] is not DataScope.SITE:
        failures.append("merged scope is not site")
    if not (0 < ttl <= 300):
        failures.append("TTL outside the 300 second contract")
    if hit_queries != 0:
        failures.append("cache hit still queried the role source")
    if median_us >= 1000.0 or p95_us >= 1000.0:
        failures.append("warm cache hit is not under one millisecond")
    if client.exists(permission_cache_key(1001, 11, version)) != 1:
        failures.append("token_version rotation did not create a new key")

    for pattern in ("authz:perm:1001:*", "authz:perm:*"):
        for found in client.scan_iter(pattern):
            client.delete(found)
    print("REDIS_CLEANUP=ok")

    if failures:
        print("REDIS_CHECK=FAIL " + "; ".join(failures))
        return 1
    print("REDIS_CHECK=OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
