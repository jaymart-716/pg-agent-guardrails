# `pg-agent-guardrails`

**Database-enforced safety rails for autonomous AI agents in PostgreSQL 15+**, paired with a zero-dependency **Python chaos & safety evaluation harness**.

Autonomous agents fail silently—re-queuing duplicate tasks, looping on broken tools overnight, burning unpriced API credits, or mutating production state without a tamper-evident trail. Application-level prompt rules and middleware checks are fragile because a buggy worker or rogue script can bypass them. **`pg-agent-guardrails` moves the core operational safety invariants into PostgreSQL itself.**

---

## Architecture

```mermaid
flowchart LR
    Trigger["Agent / Human / Webhook"] --> Enqueue["003 · enqueue_job()<br/>Idempotent Coalescing"]
    Enqueue --> Queue[("agent_jobs<br/>FOR UPDATE SKIP LOCKED")]
    Queue --> Claim["005 · claim_next_job()"]
    Claim --> Brake{"004 · run_brakes<br/>closed / open / half_open"}
    Brake -->|Blocked| Pause["Wait for Cooldown /<br/>Single Probe"]
    Brake -->|Allowed| Budget{"005 · budget_gate()<br/>Spend Cap + Fail-Closed Unpriced"}
    Budget -->|Exceeded / Unpriced| Park["Park as blocked_budget"]
    Budget -->|Allowed| Worker["Isolated Worker Execution"]
    Worker --> Outcome["record_job_outcome() + usage_ledger"]
    Outcome --> Audit[("002 · audit.change_log<br/>SHA-256 Chain + Dual DDL Locks")]
```

---

## Four Production Safety Primitives

| Module | SQL File | Safety Invariant Enforced |
| :--- | :--- | :--- |
| **1. Hash-Chained Audit Log + Dual DDL Locks** | `sql/002_hash_chained_audit_log.sql` | Every logged action is chained via `SHA-256(prev_hash + fields)` under an advisory lock (`audit.change_log`). `UPDATE`/`DELETE`/`TRUNCATE` are rejected by triggers; two mutually-guarding DDL event triggers (`audit_block_ddl` + `audit_guard_watch`) and live `pg_class.relacl` inspection (`audit_acl_ok()`) block privilege escalation or guard swapping; `audit.verify_chain()` fails if any guard is missing or disabled. |
| **2. Idempotent Job Coalescing** | `sql/003_idempotent_job_coalescing.sql` | Partial unique index over active statuses (`queued`, `claimed`, `running`, `awaiting_approval`) merges duplicate webhook/agent triggers into a single active job (`coalesced_count++`) using canonical `jsonb::text` keys, while letting finished jobs re-run cleanly. |
| **3. Circuit-Breaker Run Brakes** | `sql/004_circuit_breaker_run_brakes.sql` | 3-state circuit breaker (`closed` → `open` after 3 consecutive failures → `half_open` single-probe recovery). Failed probes double the cooldown (`900s` → `14400s`). Concurrent workers cannot claim a second job while a probe is in flight. |
| **4. Fail-Closed Budget Policies** | `sql/005_budget_policies_and_fail_closed.sql` | Per-space and per-agent monthly spend caps (`NULLS NOT DISTINCT`) with 80% warning deduplication, 100% hard-stop parking (`blocked_budget`), and **fail-closed `unpriced_policy = 'block'`** so newly added models without price metadata cannot quietly rack up unbounded bills. Raising a limit automatically releases parked jobs for re-evaluation. |

---

## Threat Model & Honest Known Limits

Adversarial testing of `002_hash_chained_audit_log.sql` originally surfaced three Postgres bypass vectors that are now closed:
1. `GRANT DELETE/UPDATE/TRUNCATE` (event triggers do not report GRANT target tables) → **closed** via live `aclexplode(relacl)` checking after every DDL statement.
2. `CREATE OR REPLACE public.audit_block_ddl()` with a no-op body → **closed** via a second independent watcher (`public.audit_guard_watch`) so each guard protects the other.
3. `DROP / ALTER EVENT TRIGGER` (PostgreSQL does not fire event triggers on event-trigger DDL) → **made visible**: `audit.lock_status()` inspects `pg_event_trigger` and `pg_trigger`, causing `audit.verify_chain()` to immediately return `ok = false`.

**Known In-Database Limits (Cannot Be Closed Inside One DB Alone):**
- A database superuser can set `session_replication_role = replica` or drop the event triggers directly (caught on next `verify_chain()` unless the superuser also rewrites the log and re-enables locks).
- Deleting the *newest* tail rows leaves a shorter valid prefix; mitigate by pinning the latest `(seq, row_hash)` externally (e.g., to an immutable external log or operator notification).

---

## Quickstart

### 1. Run the Python Chaos & Safety Eval Suite (Zero Dependencies · Python 3.11+)

```bash
python -m unittest discover -s evals -v
```

Generate a reproducible Markdown + JSON safety eval scorecard:

```bash
python -m evals.run_eval_report --json-out evals/latest-scorecard.json
```

### 2. Apply SQL Migrations to PostgreSQL 15+ & Run Live Adversarial Checks

```bash
psql "$DATABASE_URL" -f sql/001_foundation_schema.sql
psql "$DATABASE_URL" -f sql/002_hash_chained_audit_log.sql
psql "$DATABASE_URL" -f sql/003_idempotent_job_coalescing.sql
psql "$DATABASE_URL" -f sql/004_circuit_breaker_run_brakes.sql
psql "$DATABASE_URL" -f sql/005_budget_policies_and_fail_closed.sql

# Optional: run rolled-back adversarial tamper suite against a disposable test DB
pip install "psycopg[binary]"
python evals/pg_live_runner.py
```

---

## Provenance

Extracted and generalized from production guardrails built and verified across **434+ audited production changes** in [WingSteady OS](https://wingsteady.com) by **Jason Martinelli** ([jm-builds.pages.dev](https://jm-builds.pages.dev)). Run-brake and budget-policy queue patterns were inspired by open-source agent orchestration designs (such as `paperclipai/paperclip`) and adapted into atomic, single-database PostgreSQL primitives.

## License

MIT — see [LICENSE](LICENSE).
