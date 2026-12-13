"""Performance gate: a warm cache-hit permission check must stay under 1 ms."""
from __future__ import annotations

import statistics
import time

from app.iam.authz import AuthzService, DataScope, RedisPermissionCache

ITERATIONS = 2000


def test_cache_hit_latency_is_below_one_millisecond(store, service):
    warm = service.effective_permissions(101, 10)
    assert warm["crm.member.write"] is DataScope.SITE
    store.grant_queries = 0

    samples_ns: list[int] = []
    for _ in range(ITERATIONS):
        started = time.perf_counter_ns()
        service.effective_permissions(101, 10)
        samples_ns.append(time.perf_counter_ns() - started)

    samples_ns.sort()
    median_us = statistics.median(samples_ns) / 1000.0
    p95_us = samples_ns[int(ITERATIONS * 0.95) - 1] / 1000.0
    max_us = samples_ns[-1] / 1000.0
    print(f"PERF_CACHE_HIT_US={median_us:.2f}")
    print(f"PERF_CACHE_HIT_P95_US={p95_us:.2f}")
    print(f"PERF_CACHE_HIT_MAX_US={max_us:.2f}")
    print(f"PERF_SOURCE_QUERIES_DURING_BENCH={store.grant_queries}")
    print(f"PERF_ITERATIONS={ITERATIONS}")

    assert store.grant_queries == 0
    assert median_us < 1000.0
    assert p95_us < 1000.0


def test_shared_cache_path_latency_is_below_one_millisecond(store, fake_redis):
    """The same gate with the process-local memo disabled (shared cache only)."""
    service = AuthzService(store, RedisPermissionCache(fake_redis), local_cache=False)
    service.effective_permissions(101, 10)
    store.grant_queries = 0

    samples_ns: list[int] = []
    for _ in range(500):
        started = time.perf_counter_ns()
        service.effective_permissions(101, 10)
        samples_ns.append(time.perf_counter_ns() - started)

    samples_ns.sort()
    median_us = statistics.median(samples_ns) / 1000.0
    print(f"PERF_SHARED_CACHE_HIT_US={median_us:.2f}")
    print(f"PERF_SHARED_SOURCE_QUERIES={store.grant_queries}")

    assert store.grant_queries == 0
    assert median_us < 1000.0
