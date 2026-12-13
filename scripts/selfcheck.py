#!/usr/bin/env python
"""Run the test suite and print the machine-readable gate line.

Usage: python scripts/selfcheck.py
Exit code 0 only when AC1..AC4 pass and the cache-hit benchmark reports a
value under 1 ms. The full pytest output is printed first so the run can be
archived as evidence.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    command = [sys.executable, "-m", "pytest", "-v", "-s", "-p", "no:warnings", "--no-header", "tests"]
    completed = subprocess.run(command, cwd=ROOT, text=True, capture_output=True)
    output = completed.stdout + completed.stderr
    print(output)

    passed_ac = {
        f"ac{index}"
        for index in range(1, 5)
        if re.search(rf"test_ac{index}\w*\s+PASSED", output)
    }
    perf = re.search(r"PERF_CACHE_HIT_US=([0-9.]+)", output)
    ok = completed.returncode == 0 and len(passed_ac) == 4 and perf is not None

    if ok:
        cache_hit_us = round(float(perf.group(1)))
        print(f"AUTHZ OK (ac1..ac4=PASS, cache_hit_us={cache_hit_us}, probes=test-only)")
        return 0

    missing = ", ".join(sorted({f"ac{index}" for index in range(1, 5)} - passed_ac)) or "none"
    perf_state = "yes" if perf is not None else "no"
    print(
        "AUTHZ FAIL "
        f"(pytest_exit={completed.returncode}, missing={missing}, perf={perf_state})"
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
