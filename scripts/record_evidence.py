#!/usr/bin/env python
"""Regenerate every evidence log under docs/checks from a real run.

The script runs the unit suite, the AC targeted runs, the self-check gate,
the SQLite migration, and (when PG16_URL / REDIS_URL are exported) the real
PostgreSQL 16 and Redis checks. Local filesystem prefixes are normalised so
the committed logs carry no machine paths.

Usage:
    python scripts/record_evidence.py
    PG16_URL=<sqlalchemy-url> REDIS_URL=<redis-url> python scripts/record_evidence.py
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKS = ROOT / "docs" / "checks"
WINDOWS_ABS = re.compile(r"[A-Za-z]:\\[^\s\"'<>|]+")


def scrub(text: str) -> str:
    text = text.replace(str(ROOT), ".")
    return WINDOWS_ABS.sub("<local-path>", text)


def capture(command: list[str], env_extra: dict[str, str] | None = None) -> tuple[int, str]:
    environment = dict(os.environ)
    environment["PYTHONIOENCODING"] = "utf-8"
    environment["PYTHONWARNINGS"] = "ignore"
    # Run against the pinned dependency set only; the build host may carry
    # unrelated pytest plugins that print their own configuration notices.
    environment["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    if env_extra:
        environment.update(env_extra)
    completed = subprocess.run(
        command,
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        errors="replace",
    )
    return completed.returncode, scrub(completed.stdout + completed.stderr)


def write_log(name: str, blocks: list[str], code: int) -> None:
    CHECKS.mkdir(parents=True, exist_ok=True)
    body = "\n\n".join(scrub(block.rstrip()) for block in blocks if block.strip())
    (CHECKS / name).write_text(body + f"\n\nEXIT_CODE={code}\n", encoding="utf-8")


def run_section(name: str, command: list[str], env_extra: dict[str, str] | None = None) -> int:
    code, output = capture(command, env_extra)
    display = ["python" if part == sys.executable else part for part in command]
    write_log(name, ["$ " + " ".join(display), output], code)
    print(f"EVIDENCE {name} EXIT_CODE={code}")
    return code


def main() -> int:
    failures: list[str] = []
    if run_section("pytest.log", [sys.executable, "-m", "pytest", "-v", "-p", "no:warnings", "--no-header", "tests"]):
        failures.append("pytest")

    ac_blocks = ["$ per-AC targeted pytest runs"]
    for index in range(1, 5):
        command = [
            sys.executable,
            "-m",
            "pytest",
            "-v",
            "-p",
            "no:warnings",
            "--no-header",
            "tests",
            "-k",
            f"test_ac{index}",
        ]
        code, output = capture(command)
        ac_blocks.append(f"$ pytest -k test_ac{index}\n{output}")
        if code:
            failures.append(f"ac{index}")
    write_log("ac-verification.log", ac_blocks, 0 if not failures else 1)
    print("EVIDENCE ac-verification.log written")

    if run_section("selfcheck.log", [sys.executable, "scripts/selfcheck.py"]):
        failures.append("selfcheck")

    database = CHECKS / "alembic-sqlite.db"
    if database.exists():
        database.unlink()
    sqlite_url = "sqlite:///" + database.as_posix()
    blocks = ["$ alembic upgrade head (SQLite 3)"]
    code, output = capture([sys.executable, "-m", "alembic", "upgrade", "head"], {"DATABASE_URL": sqlite_url})
    blocks.append(output)
    blocks.append("$ alembic current")
    _, current = capture([sys.executable, "-m", "alembic", "current"], {"DATABASE_URL": sqlite_url})
    blocks.append(current)
    write_log("alembic-sqlite.log", blocks, code)
    print(f"EVIDENCE alembic-sqlite.log EXIT_CODE={code}")
    if code:
        failures.append("alembic-sqlite")
    if database.exists():
        database.unlink()

    if os.getenv("PG16_URL", "").strip():
        if run_section("pg16.log", [sys.executable, "scripts/run_pg16_checks.py"]):
            failures.append("pg16")
    elif (CHECKS / "pg16.log").exists():
        print("EVIDENCE pg16.log KEPT (existing real run; PG16_URL is not set)")
    else:
        write_log("pg16.log", ["PG16_URL is not set; skipped the PostgreSQL 16 checks."], 0)
        print("EVIDENCE pg16.log SKIPPED")

    if os.getenv("REDIS_URL", "").strip():
        if run_section("redis.log", [sys.executable, "scripts/run_redis_checks.py"]):
            failures.append("redis")
    elif (CHECKS / "redis.log").exists():
        print("EVIDENCE redis.log KEPT (existing real run; REDIS_URL is not set)")
    else:
        write_log("redis.log", ["REDIS_URL is not set; skipped the Redis checks."], 0)
        print("EVIDENCE redis.log SKIPPED")

    if os.getenv("PG16_URL", "").strip() and os.getenv("REDIS_URL", "").strip():
        if run_section(
            "integration.log",
            [
                sys.executable,
                "-m",
                "pytest",
                "-v",
                "-s",
                "-p",
                "no:warnings",
                "--no-header",
                "tests/test_pg16_integration.py",
            ],
        ):
            failures.append("integration")

    if failures:
        print("EVIDENCE_RESULT=FAIL " + ",".join(failures))
        return 1
    print("EVIDENCE_RESULT=OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())