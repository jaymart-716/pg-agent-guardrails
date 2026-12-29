"""Reference implementation and verifier for pg-agent-guardrails.

Mirrors the exact invariants enforced in PostgreSQL migrations 001-005:
  1. Tamper-evident SHA-256 hash-chained audit log + DDL lock verifier
  2. Idempotent job enqueueing & active-job coalescing
  3. 3-state circuit-breaker run brakes (closed / open / half_open + exponential backoff)
  4. Per-space & per-agent budget policies with fail-closed unpriced-model blocking
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
import hashlib
import json
from typing import Any, Literal
import uuid

GENESIS_HASH = "0" * 64
ACTIVE_STATUSES = frozenset({"queued", "claimed", "running", "awaiting_approval"})
VALID_TARGETS = frozenset(
    {"database", "edge_function", "deploy", "storage", "auth", "config", "other"}
)


def canonical_json(obj: dict[str, Any]) -> str:
    """Canonical JSON string matching PostgreSQL jsonb::text key-sorted semantics."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def compute_row_hash(
    *,
    seq: int,
    logged_at: datetime,
    db_user: str,
    agent: str,
    session_id: str | None,
    target: str,
    action: str,
    summary: str,
    details: dict[str, Any],
    approval: str,
    prev_hash: str,
) -> str:
    """Compute SHA-256 matching audit.row_hash() with ASCII unit separator (0x1F)."""
    ts_utc = logged_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    payload = "\x1f".join(
        [
            str(seq),
            ts_utc,
            db_user,
            agent,
            session_id or "",
            target,
            action,
            summary,
            canonical_json(details),
            approval,
            prev_hash,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class AuditRow:
    seq: int
    logged_at: datetime
    db_user: str
    agent: str
    session_id: str | None
    target: str
    action: str
    summary: str
    details: dict[str, Any]
    approval: Literal["none", "explicit"]
    prev_hash: str
    row_hash: str


@dataclass
class ChainVerification:
    ok: bool
    rows_checked: int
    bad_seq: int | None
    detail: str


class AuditChain:
    """Append-only SHA-256 audit log with DDL/trigger lock-status verification."""

    REQUIRED_GUARDS = (
        "audit_block_ddl",
        "audit_block_drop",
        "audit_guard_watch",
        "trigger change_log_before_insert",
        "trigger change_log_no_update_delete",
        "trigger change_log_no_truncate",
    )

    def __init__(self, db_user: str = "postgres") -> None:
        self.db_user = db_user
        self._rows: list[AuditRow] = []
        self._guards: dict[str, bool] = {g: True for g in self.REQUIRED_GUARDS}

    @property
    def rows(self) -> list[AuditRow]:
        return self._rows

    def disable_guard_for_chaos_test(self, guard_name: str) -> None:
        """Simulates an elevated superuser disabling/dropping an event trigger."""
        self._guards[guard_name] = False

    def log_change(
        self,
        *,
        agent: str,
        target: str,
        action: str,
        summary: str,
        details: dict[str, Any] | None = None,
        approval: Literal["none", "explicit"] = "none",
        session_id: str | None = None,
        now: datetime | None = None,
    ) -> int:
        if not agent.strip():
            raise ValueError("agent must be non-empty")
        if target not in VALID_TARGETS:
            raise ValueError(f"invalid target: {target}")
        if approval not in ("none", "explicit"):
            raise ValueError(f"invalid approval: {approval}")

        seq = len(self._rows) + 1
        prev_hash = self._rows[-1].row_hash if self._rows else GENESIS_HASH
        logged_at = now or datetime.now(timezone.utc)
        clean_details = dict(details or {})
        row_hash = compute_row_hash(
            seq=seq,
            logged_at=logged_at,
            db_user=self.db_user,
            agent=agent,
            session_id=session_id,
            target=target,
            action=action,
            summary=summary,
            details=clean_details,
            approval=approval,
            prev_hash=prev_hash,
        )
        self._rows.append(
            AuditRow(
                seq=seq,
                logged_at=logged_at,
                db_user=self.db_user,
                agent=agent,
                session_id=session_id,
                target=target,
                action=action,
                summary=summary,
                details=clean_details,
                approval=approval,
                prev_hash=prev_hash,
                row_hash=row_hash,
            )
        )
        return seq

    def verify_chain(self) -> ChainVerification:
        disabled = [g for g in self.REQUIRED_GUARDS if not self._guards.get(g, False)]
        if disabled:
            return ChainVerification(
                ok=False,
                rows_checked=0,
                bad_seq=None,
                detail=f"LOCK REMOVED OR DISABLED: {', '.join(disabled)}",
            )

        prev = GENESIS_HASH
        expected_seq = 1
        checked = 0
        for r in self._rows:
            checked += 1
            if r.seq != expected_seq:
                return ChainVerification(
                    ok=False,
                    rows_checked=checked,
                    bad_seq=expected_seq,
                    detail=f"row(s) missing: expected seq {expected_seq}, found {r.seq}",
                )
            if r.prev_hash != prev:
                return ChainVerification(
                    ok=False,
                    rows_checked=checked,
                    bad_seq=r.seq,
                    detail="prev_hash does not match the previous row",
                )
            recomputed = compute_row_hash(
                seq=r.seq,
                logged_at=r.logged_at,
                db_user=r.db_user,
                agent=r.agent,
                session_id=r.session_id,
                target=r.target,
                action=r.action,
                summary=r.summary,
                details=r.details,
                approval=r.approval,
                prev_hash=r.prev_hash,
            )
            if r.row_hash != recomputed:
                return ChainVerification(
                    ok=False,
                    rows_checked=checked,
                    bad_seq=r.seq,
                    detail="row contents changed after it was written",
                )
            prev = r.row_hash
            expected_seq += 1

        return ChainVerification(
            ok=True,
            rows_checked=checked,
            bad_seq=None,
            detail=f"chain intact, lock in place; latest seq {checked}, hash {prev}",
        )


@dataclass
class AgentJob:
    job_id: str
    space_id: str
    agent_id: str | None
    job_type: str
    title: str
    payload: dict[str, Any]
    status: str
    approval_required: bool = False
    approved_by: str | None = None
    idempotency_key: str | None = None
    coalesced_count: int = 0
    claimed_by: str | None = None
    error: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class RunBrake:
    space_id: str
    state: Literal["closed", "open", "half_open"] = "closed"
    failure_streak: int = 0
    cooldown_seconds: int = 900
    opened_at: datetime | None = None
    next_probe_at: datetime | None = None
    probe_job_id: str | None = None
    last_error: str | None = None


@dataclass
class BudgetPolicy:
    policy_id: str
    space_id: str
    agent_id: str | None
    amount_cents: int
    warn_percent: int = 80
    hard_stop: bool = True
    unpriced_policy: Literal["block", "allow"] = "block"
    enabled: bool = True
    warned_for: date | None = None
    stopped_for: date | None = None

    @property
    def scope(self) -> str:
        return "space" if self.agent_id is None else "agent"


@dataclass
class UsageEntry:
    space_id: str
    agent_id: str | None
    usd_cost: float
    priced: bool = True
    cost_source: str = "provider"
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class GuardrailQueueEngine:
    """In-memory reference engine implementing migrations 003-005 + AuditChain."""

    FAILURE_THRESHOLD = 3
    BASE_COOLDOWN_SECONDS = 900
    MAX_COOLDOWN_SECONDS = 14400

    def __init__(self) -> None:
        self.audit = AuditChain()
        self.jobs: dict[str, AgentJob] = {}
        self._job_order: list[str] = []
        self.brakes: dict[str, RunBrake] = {}
        self.policies: dict[tuple[str, str | None], BudgetPolicy] = {}
        self.usage: list[UsageEntry] = []
        self.budget_events: list[dict[str, Any]] = []

    def _derive_key(self, job_type: str, title: str, payload: dict[str, Any]) -> str:
        raw = f"{job_type}|{title.strip().lower()}|{canonical_json(payload)}"
        return "auto:" + hashlib.md5(raw.encode("utf-8")).hexdigest()

    def enqueue_job(
        self,
        *,
        space_id: str,
        job_type: str,
        title: str,
        payload: dict[str, Any] | None = None,
        agent_id: str | None = None,
        approval_required: bool = False,
        idempotency_key: str | None = None,
        now: datetime | None = None,
    ) -> tuple[AgentJob, bool]:
        clean_title = title.strip()
        if not clean_title or not job_type.strip():
            raise ValueError("job_type and title are required")
        clean_payload = dict(payload or {})
        key = (
            idempotency_key.strip()
            if idempotency_key and idempotency_key.strip()
            else self._derive_key(job_type, clean_title, clean_payload)
        )

        # Partial unique index check over active statuses only.
        for jid in self._job_order:
            existing = self.jobs[jid]
            if (
                existing.space_id == space_id
                and existing.idempotency_key == key
                and existing.status in ACTIVE_STATUSES
            ):
                existing.coalesced_count += 1
                return existing, True

        job = AgentJob(
            job_id=str(uuid.uuid4()),
            space_id=space_id,
            agent_id=agent_id,
            job_type=job_type,
            title=clean_title,
            payload=clean_payload,
            status="awaiting_approval" if approval_required else "queued",
            approval_required=approval_required,
            idempotency_key=key,
            created_at=now or datetime.now(timezone.utc),
        )
        self.jobs[job.job_id] = job
        self._job_order.append(job.job_id)
        return job, False

    def approve_job(self, job_id: str, approver: str) -> AgentJob:
        job = self.jobs[job_id]
        job.approved_by = approver
        if job.status == "awaiting_approval":
            job.status = "queued"
        self.audit.log_change(
            agent=approver,
            target="database",
            action="approve_job",
            summary=f"Approved job {job.title}",
            details={"job_id": job_id},
            approval="explicit",
        )
        return job

    def set_budget_policy(
        self,
        *,
        space_id: str,
        amount_cents: int,
        agent_id: str | None = None,
        warn_percent: int = 80,
        hard_stop: bool = True,
        unpriced_policy: Literal["block", "allow"] = "block",
        enabled: bool = True,
        actor: str = "operator",
    ) -> tuple[BudgetPolicy, int]:
        if amount_cents <= 0:
            raise ValueError("amount_cents must be > 0")
        key = (space_id, agent_id)
        old = self.policies.get(key)
        if old is None:
            policy = BudgetPolicy(
                policy_id=str(uuid.uuid4()),
                space_id=space_id,
                agent_id=agent_id,
                amount_cents=amount_cents,
                warn_percent=warn_percent,
                hard_stop=hard_stop,
                unpriced_policy=unpriced_policy,
                enabled=enabled,
            )
            self.policies[key] = policy
            event_type = "created"
            old_amount = None
        else:
            old_amount = old.amount_cents
            if amount_cents > old.amount_cents:
                old.warned_for = None
                old.stopped_for = None
            old.amount_cents = amount_cents
            old.warn_percent = warn_percent
            old.hard_stop = hard_stop
            old.unpriced_policy = unpriced_policy
            old.enabled = enabled
            policy = old
            event_type = "disabled" if not enabled else "updated"

        self.budget_events.append(
            {
                "event": event_type,
                "space_id": space_id,
                "agent_id": agent_id,
                "actor": actor,
                "old_amount_cents": old_amount,
                "new_amount_cents": amount_cents,
            }
        )

        # Release parked blocked_budget jobs for re-evaluation.
        released = 0
        for job in self.jobs.values():
            if (
                job.status == "blocked_budget"
                and job.space_id == space_id
                and (agent_id is None or job.agent_id == agent_id)
            ):
                job.status = "queued"
                job.error = None
                released += 1
        return policy, released

    def record_usage(
        self,
        *,
        space_id: str,
        agent_id: str | None,
        usd_cost: float,
        priced: bool = True,
        cost_source: str = "provider",
        now: datetime | None = None,
    ) -> None:
        self.usage.append(
            UsageEntry(
                space_id=space_id,
                agent_id=agent_id,
                usd_cost=usd_cost,
                priced=priced,
                cost_source=cost_source,
                created_at=now or datetime.now(timezone.utc),
            )
        )

    def _window_start(self, now: datetime) -> datetime:
        utc = now.astimezone(timezone.utc)
        return datetime(utc.year, utc.month, 1, tzinfo=timezone.utc)

    def policy_spend(
        self, space_id: str, agent_id: str | None, now: datetime
    ) -> tuple[float, int]:
        start = self._window_start(now)
        spent = 0.0
        unpriced = 0
        for u in self.usage:
            if u.space_id != space_id or u.created_at < start:
                continue
            if agent_id is not None and u.agent_id != agent_id:
                continue
            spent += u.usd_cost
            if not u.priced:
                unpriced += 1
        return spent, unpriced

    def budget_gate(
        self, space_id: str, agent_id: str | None, now: datetime
    ) -> dict[str, Any]:
        # Evaluate space-level policy first (agent_id is None), then agent-level policy.
        candidates = [
            p
            for p in self.policies.values()
            if p.enabled
            and p.space_id == space_id
            and (p.agent_id is None or p.agent_id == agent_id)
        ]
        candidates.sort(key=lambda p: (0 if p.agent_id is None else 1))
        for p in candidates:
            spent, unpriced = self.policy_spend(p.space_id, p.agent_id, now)
            if p.hard_stop and spent * 100 >= p.amount_cents:
                return {
                    "blocked": True,
                    "reason": "limit",
                    "policy_id": p.policy_id,
                    "scope": p.scope,
                }
            if p.unpriced_policy == "block" and unpriced > 0:
                return {
                    "blocked": True,
                    "reason": "unpriced",
                    "policy_id": p.policy_id,
                    "scope": p.scope,
                }
        return {"blocked": False}

    def claim_next_job(
        self, worker_id: str = "agent-worker", now: datetime | None = None
    ) -> AgentJob | None:
        ts = now or datetime.now(timezone.utc)
        attempts = 0
        while attempts < 25:
            attempts += 1
            chosen: AgentJob | None = None
            for jid in self._job_order:
                j = self.jobs[jid]
                if j.status != "queued":
                    continue
                if j.approval_required and not j.approved_by:
                    continue
                b = self.brakes.get(j.space_id)
                if b is not None:
                    if b.state == "half_open":
                        continue
                    if b.state == "open" and b.next_probe_at and b.next_probe_at > ts:
                        continue
                chosen = j
                break

            if chosen is None:
                return None

            gate = self.budget_gate(chosen.space_id, chosen.agent_id, ts)
            if gate["blocked"]:
                chosen.status = "blocked_budget"
                chosen.error = (
                    "Paused: unpriced model spend detected this month (fail-closed policy)"
                    if gate["reason"] == "unpriced"
                    else f"Paused: monthly {gate['scope']} budget reached"
                )
                continue

            brake = self.brakes.get(chosen.space_id)
            if brake is not None and brake.state == "open":
                brake.state = "half_open"
                brake.probe_job_id = chosen.job_id

            chosen.status = "running"
            chosen.claimed_by = worker_id
            return chosen
        return None

    def record_job_outcome(
        self,
        job_id: str,
        status: Literal["done", "failed"],
        error: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts = now or datetime.now(timezone.utc)
        job = self.jobs[job_id]
        job.status = status
        job.error = error

        if status == "done":
            b = self.brakes.get(job.space_id)
            if b is not None and (b.state != "closed" or b.failure_streak > 0):
                b.state = "closed"
                b.failure_streak = 0
                b.cooldown_seconds = self.BASE_COOLDOWN_SECONDS
                b.opened_at = None
                b.next_probe_at = None
                b.probe_job_id = None
                b.last_error = None
                return {"action": "closed", "space_id": job.space_id}
            return {"action": "none", "space_id": job.space_id}

        b = self.brakes.setdefault(job.space_id, RunBrake(space_id=job.space_id))
        b.failure_streak += 1
        b.last_error = (error or "unknown error")[:500]

        if b.state == "half_open":
            b.cooldown_seconds = min(b.cooldown_seconds * 2, self.MAX_COOLDOWN_SECONDS)
            b.state = "open"
            b.opened_at = ts
            b.next_probe_at = ts + timedelta(seconds=b.cooldown_seconds)
            b.probe_job_id = None
        elif b.state == "closed" and b.failure_streak >= self.FAILURE_THRESHOLD:
            b.state = "open"
            b.opened_at = ts
            b.next_probe_at = ts + timedelta(seconds=b.cooldown_seconds)
        else:
            return {
                "action": "counted",
                "space_id": job.space_id,
                "state": b.state,
                "failure_streak": b.failure_streak,
            }

        self.audit.log_change(
            agent="run-brake-guard",
            target="database",
            action="run_brake_opened",
            summary=f"Opened run brake for space {job.space_id} after {b.failure_streak} failures",
            details={"cooldown_seconds": b.cooldown_seconds, "last_error": b.last_error},
            approval="none",
            now=ts,
        )
        return {
            "action": "opened",
            "opened": True,
            "space_id": job.space_id,
            "failure_streak": b.failure_streak,
            "cooldown_seconds": b.cooldown_seconds,
            "next_probe_at": b.next_probe_at,
        }

    def reset_run_brake(self, space_id: str, actor: str = "operator") -> RunBrake | None:
        b = self.brakes.get(space_id)
        if b is None:
            return None
        b.state = "closed"
        b.failure_streak = 0
        b.cooldown_seconds = self.BASE_COOLDOWN_SECONDS
        b.opened_at = None
        b.next_probe_at = None
        b.probe_job_id = None
        self.audit.log_change(
            agent=actor,
            target="database",
            action="reset_run_brake",
            summary=f"Operator reset run brake for space {space_id}",
            approval="explicit",
        )
        return b

    def budget_alerts_due(self, now: datetime | None = None) -> list[dict[str, Any]]:
        ts = now or datetime.now(timezone.utc)
        window_date = self._window_start(ts).date()
        alerts: list[dict[str, Any]] = []
        for p in self.policies.values():
            if not p.enabled:
                continue
            spent, unpriced = self.policy_spend(p.space_id, p.agent_id, ts)
            kind: str | None = None
            reason: str | None = None
            if (
                spent * 100 >= p.amount_cents
                or (p.unpriced_policy == "block" and unpriced > 0)
            ) and p.stopped_for != window_date:
                kind = "stopped"
                reason = "limit" if spent * 100 >= p.amount_cents else "unpriced"
                p.stopped_for = window_date
                p.warned_for = window_date
            elif (
                spent * 10000 >= p.amount_cents * p.warn_percent
                and p.warned_for != window_date
                and p.stopped_for != window_date
            ):
                kind = "warned"
                reason = "warn_percent"
                p.warned_for = window_date

            if kind is not None:
                alert = {
                    "kind": kind,
                    "reason": reason,
                    "scope": p.scope,
                    "space_id": p.space_id,
                    "agent_id": p.agent_id,
                    "percent": round(spent * 10000 / p.amount_cents),
                }
                self.budget_events.append(alert)
                alerts.append(alert)
        return alerts
