"""Optional live PostgreSQL 15+ adversarial integration test runner.

Applies migrations 001-005 to a disposable test database pointed to by DATABASE_URL
and verifies that real PostgreSQL triggers, event triggers, and RLS/ACL guards reject
tampering while rolling back every test transaction cleanly.

Usage:
    pip install psycopg[binary]
    DATABASE_URL=postgresql://postgres:postgres@localhost:5432/guardrails_test python evals/pg_live_runner.py
"""

from __future__ import annotations

import os
from pathlib import Path
import sys


def main() -> int:
    dsn = os.environ.get("DATABASE_URL", "").strip()
    if not dsn:
        print("Set DATABASE_URL to a disposable PostgreSQL 15+ test database before running.")
        return 2

    try:
        import psycopg  # type: ignore
    except ImportError:
        print("Install psycopg first: pip install 'psycopg[binary]'")
        return 2

    sql_dir = Path(__file__).resolve().parent.parent / "sql"
    migrations = sorted(sql_dir.glob("*.sql"))

    with psycopg.connect(dsn, autocommit=False) as conn:
        with conn.cursor() as cur:
            for mig in migrations:
                print(f"[apply] {mig.name}")
                cur.execute(mig.read_text(encoding="utf-8"))
        conn.commit()

        # Verify hash-chained insert + tamper rejections (each inside a savepoint).
        with conn.cursor() as cur:
            cur.execute(
                "select audit.log_change('eval-runner', 'database', 'smoke', 'initial entry', '{}'::jsonb, 'explicit')"
            )
            seq = cur.fetchone()[0]
            print(f"[ok] audit.log_change -> seq {seq}")

            cur.execute("select ok, rows_checked, detail from audit.verify_chain()")
            ok, checked, detail = cur.fetchone()
            assert ok, f"verify_chain failed: {detail}"
            print(f"[ok] audit.verify_chain -> {checked} rows ({detail})")

            adversarial_queries = [
                ("UPDATE row", "update audit.change_log set summary = 'tampered' where seq = 1"),
                ("DELETE row", "delete from audit.change_log where seq = 1"),
                ("TRUNCATE table", "truncate audit.change_log"),
                ("GRANT DELETE", "grant delete on audit.change_log to public"),
                (
                    "Replace DDL guard",
                    "create or replace function public.audit_block_ddl() returns event_trigger language plpgsql as $$ begin end; $$",
                ),
            ]
            for label, sql in adversarial_queries:
                cur.execute("savepoint adv_test")
                blocked = False
                try:
                    cur.execute(sql)
                except Exception as exc:
                    blocked = True
                    print(f"[blocked as expected] {label}: {str(exc).splitlines()[0]}")
                finally:
                    cur.execute("rollback to savepoint adv_test")
                if not blocked:
                    print(f"[FAIL] Adversarial query was NOT blocked: {label}")
                    return 1
        conn.commit()

    print("\nAll live PostgreSQL adversarial guardrail checks PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
