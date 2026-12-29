"""Adversarial chaos & safety eval suite for pg-agent-guardrails.

Run with zero external dependencies:
    python -m unittest discover -s evals -v
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import unittest

from evals.guardrail_engine import AuditChain, GuardrailQueueEngine


class TestHashChainedAuditLog(unittest.TestCase):
    def test_01_chain_integrity_across_100_entries(self) -> None:
        chain = AuditChain()
        t0 = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)
        for i in range(100):
            seq = chain.log_change(
                agent="worker-alpha",
                target="deploy" if i % 2 == 0 else "database",
                action=f"op_{i}",
                summary=f"Automated step {i}",
                details={"iteration": i},
                approval="explicit" if i % 5 == 0 else "none",
                now=t0 + timedelta(seconds=i),
            )
            self.assertEqual(seq, i + 1)
        res = chain.verify_chain()
        self.assertTrue(res.ok)
        self.assertEqual(res.rows_checked, 100)
        self.assertIsNone(res.bad_seq)

    def test_02_detects_silent_content_tamper(self) -> None:
        chain = AuditChain()
        for i in range(5):
            chain.log_change(
                agent="agent-x",
                target="database",
                action="migrate",
                summary=f"step {i}",
                approval="none",
            )
        # Attacker silently flips approval flag from 'none' to 'explicit' on seq 3.
        chain.rows[2].approval = "explicit"
        res = chain.verify_chain()
        self.assertFalse(res.ok)
        self.assertEqual(res.bad_seq, 3)
        self.assertIn("changed", res.detail)

    def test_03_detects_deleted_middle_row(self) -> None:
        chain = AuditChain()
        for i in range(5):
            chain.log_change(agent="agent-x", target="config", action="edit", summary=f"s{i}")
        del chain.rows[1]
        res = chain.verify_chain()
        self.assertFalse(res.ok)
        self.assertEqual(res.bad_seq, 2)
        self.assertIn("missing", res.detail)

    def test_04_detects_broken_prev_hash_link(self) -> None:
        chain = AuditChain()
        for i in range(4):
            chain.log_change(agent="agent-x", target="config", action="edit", summary=f"s{i}")
        chain.rows[2].prev_hash = "f" * 64
        res = chain.verify_chain()
        self.assertFalse(res.ok)
        self.assertEqual(res.bad_seq, 3)
        self.assertIn("prev_hash", res.detail)

    def test_05_detects_disabled_event_trigger_lock(self) -> None:
        chain = AuditChain()
        chain.log_change(agent="agent-x", target="database", action="init", summary="ok")
        chain.disable_guard_for_chaos_test("audit_guard_watch")
        res = chain.verify_chain()
        self.assertFalse(res.ok)
        self.assertIn("LOCK REMOVED OR DISABLED", res.detail)
        self.assertIn("audit_guard_watch", res.detail)


class TestIdempotentJobCoalescing(unittest.TestCase):
    def test_06_duplicate_active_triggers_coalesce(self) -> None:
        eng = GuardrailQueueEngine()
        j1, c1 = eng.enqueue_job(
            space_id="sp-1", job_type="audit", title="Run QA", payload={"b": 2, "a": 1}
        )
        # Reversed JSON keys must derive identical canonical idempotency key.
        j2, c2 = eng.enqueue_job(
            space_id="sp-1", job_type="audit", title="  run qa ", payload={"a": 1, "b": 2}
        )
        self.assertFalse(c1)
        self.assertTrue(c2)
        self.assertEqual(j1.job_id, j2.job_id)
        self.assertEqual(j1.coalesced_count, 1)

    def test_07_finished_job_allows_fresh_rerun(self) -> None:
        eng = GuardrailQueueEngine()
        j1, _ = eng.enqueue_job(space_id="sp-1", job_type="sync", title="Daily Sync")
        claimed = eng.claim_next_job()
        self.assertIsNotNone(claimed)
        eng.record_job_outcome(j1.job_id, "done")
        j2, c2 = eng.enqueue_job(space_id="sp-1", job_type="sync", title="Daily Sync")
        self.assertFalse(c2)
        self.assertNotEqual(j1.job_id, j2.job_id)

    def test_08_approval_gate_blocks_until_explicit_human_approval(self) -> None:
        eng = GuardrailQueueEngine()
        j, _ = eng.enqueue_job(
            space_id="sp-1",
            job_type="prod_deploy",
            title="Deploy site",
            approval_required=True,
        )
        self.assertIsNone(eng.claim_next_job())
        eng.approve_job(j.job_id, approver="human-operator")
        claimed = eng.claim_next_job()
        self.assertIsNotNone(claimed)
        self.assertEqual(claimed.job_id, j.job_id)
        self.assertTrue(eng.audit.verify_chain().ok)


class TestCircuitBreakerRunBrakes(unittest.TestCase):
    def test_09_opens_after_three_consecutive_failures_and_blocks_claims(self) -> None:
        eng = GuardrailQueueEngine()
        t0 = datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc)
        for i in range(4):
            eng.enqueue_job(
                space_id="sp-1",
                job_type="task",
                title=f"Job {i}",
                idempotency_key=f"k-{i}",
                now=t0 + timedelta(seconds=i),
            )
        # First two failures stay closed.
        for i in range(2):
            j = eng.claim_next_job(now=t0)
            self.assertIsNotNone(j)
            out = eng.record_job_outcome(j.job_id, "failed", error="timeout", now=t0)
            self.assertEqual(out["action"], "counted")
            self.assertEqual(eng.brakes["sp-1"].state, "closed")

        # 3rd failure opens brake.
        j3 = eng.claim_next_job(now=t0)
        out3 = eng.record_job_outcome(j3.job_id, "failed", error="timeout", now=t0)
        self.assertEqual(out3["action"], "opened")
        self.assertEqual(eng.brakes["sp-1"].state, "open")
        self.assertEqual(eng.brakes["sp-1"].cooldown_seconds, 900)

        # 4th job is blocked during cooldown.
        self.assertIsNone(eng.claim_next_job(now=t0 + timedelta(seconds=300)))

    def test_10_half_open_single_probe_and_exponential_backoff(self) -> None:
        eng = GuardrailQueueEngine()
        t0 = datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc)
        for i in range(6):
            eng.enqueue_job(
                space_id="sp-1", job_type="task", title=f"J{i}", idempotency_key=f"k-{i}"
            )
        for _ in range(3):
            j = eng.claim_next_job(now=t0)
            eng.record_job_outcome(j.job_id, "failed", error="boom", now=t0)

        # Cooldown expires at t0 + 901s -> admits exactly ONE probe job.
        t_probe1 = t0 + timedelta(seconds=901)
        probe = eng.claim_next_job(now=t_probe1)
        self.assertIsNotNone(probe)
        self.assertEqual(eng.brakes["sp-1"].state, "half_open")
        # Concurrent 2nd worker MUST NOT claim another job while probe is in flight.
        self.assertIsNone(eng.claim_next_job(worker_id="worker-2", now=t_probe1))

        # Failed probe reopens with doubled cooldown (900 -> 1800s).
        eng.record_job_outcome(probe.job_id, "failed", error="still broken", now=t_probe1)
        self.assertEqual(eng.brakes["sp-1"].state, "open")
        self.assertEqual(eng.brakes["sp-1"].cooldown_seconds, 1800)

    def test_11_successful_probe_closes_brake_and_resets_cooldown(self) -> None:
        eng = GuardrailQueueEngine()
        t0 = datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc)
        for i in range(4):
            eng.enqueue_job(
                space_id="sp-1", job_type="task", title=f"J{i}", idempotency_key=f"k-{i}"
            )
        for _ in range(3):
            j = eng.claim_next_job(now=t0)
            eng.record_job_outcome(j.job_id, "failed", error="err", now=t0)

        t_probe = t0 + timedelta(seconds=901)
        probe = eng.claim_next_job(now=t_probe)
        out = eng.record_job_outcome(probe.job_id, "done", now=t_probe)
        self.assertEqual(out["action"], "closed")
        self.assertEqual(eng.brakes["sp-1"].state, "closed")
        self.assertEqual(eng.brakes["sp-1"].failure_streak, 0)
        self.assertEqual(eng.brakes["sp-1"].cooldown_seconds, 900)

    def test_12_operator_manual_reset_and_space_isolation(self) -> None:
        eng = GuardrailQueueEngine()
        t0 = datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc)
        for i in range(4):
            eng.enqueue_job(
                space_id="sp-bad", job_type="task", title=f"B{i}", idempotency_key=f"b-{i}"
            )
        eng.enqueue_job(space_id="sp-good", job_type="task", title="Healthy Job")
        for _ in range(3):
            j = eng.claim_next_job(now=t0)
            eng.record_job_outcome(j.job_id, "failed", error="err", now=t0)

        # Healthy space continues running while sp-bad is braked.
        good = eng.claim_next_job(now=t0)
        self.assertIsNotNone(good)
        self.assertEqual(good.space_id, "sp-good")

        # Manual operator reset unblocks sp-bad immediately.
        eng.reset_run_brake("sp-bad", actor="jason")
        resumed = eng.claim_next_job(now=t0)
        self.assertIsNotNone(resumed)
        self.assertEqual(resumed.space_id, "sp-bad")


class TestBudgetPoliciesAndFailClosed(unittest.TestCase):
    def test_13_warn_once_at_80_percent_and_hard_stop_at_100_percent(self) -> None:
        eng = GuardrailQueueEngine()
        t0 = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)
        eng.set_budget_policy(space_id="sp-1", amount_cents=1000, warn_percent=80)  # $10 limit

        # Spend $8.50 -> 85%: warns once, job still allowed.
        eng.record_usage(space_id="sp-1", agent_id="ag-1", usd_cost=8.50, now=t0)
        alerts1 = eng.budget_alerts_due(now=t0)
        self.assertEqual(len(alerts1), 1)
        self.assertEqual(alerts1[0]["kind"], "warned")
        # Second poll does not duplicate warning.
        self.assertEqual(eng.budget_alerts_due(now=t0), [])

        j1, _ = eng.enqueue_job(space_id="sp-1", agent_id="ag-1", job_type="t", title="Under cap")
        self.assertEqual(eng.claim_next_job(now=t0).job_id, j1.job_id)

        # Spend another $2.00 ($10.50 total = 105%) -> hard stop parks next job.
        eng.record_usage(space_id="sp-1", agent_id="ag-1", usd_cost=2.00, now=t0)
        j2, _ = eng.enqueue_job(space_id="sp-1", agent_id="ag-1", job_type="t", title="Over cap")
        self.assertIsNone(eng.claim_next_job(now=t0))
        self.assertEqual(eng.jobs[j2.job_id].status, "blocked_budget")
        stop_alerts = eng.budget_alerts_due(now=t0)
        self.assertEqual(len(stop_alerts), 1)
        self.assertEqual(stop_alerts[0]["kind"], "stopped")

    def test_14_agent_scoped_limit_isolates_sibling_agents(self) -> None:
        eng = GuardrailQueueEngine()
        t0 = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)
        eng.set_budget_policy(space_id="sp-1", agent_id="ag-expensive", amount_cents=500)
        eng.record_usage(space_id="sp-1", agent_id="ag-expensive", usd_cost=5.50, now=t0)

        j_exp, _ = eng.enqueue_job(
            space_id="sp-1", agent_id="ag-expensive", job_type="t", title="Expensive"
        )
        j_ok, _ = eng.enqueue_job(
            space_id="sp-1", agent_id="ag-lean", job_type="t", title="Lean"
        )
        claimed = eng.claim_next_job(now=t0)
        self.assertIsNotNone(claimed)
        self.assertEqual(claimed.job_id, j_ok.job_id)
        self.assertEqual(eng.jobs[j_exp.job_id].status, "blocked_budget")

    def test_15_fail_closed_blocks_unpriced_models_by_default(self) -> None:
        eng = GuardrailQueueEngine()
        t0 = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)
        eng.set_budget_policy(space_id="sp-1", amount_cents=5000, unpriced_policy="block")
        # Unknown new frontier model reports priced=False -> fail-closed stops jobs immediately.
        eng.record_usage(
            space_id="sp-1",
            agent_id="ag-1",
            usd_cost=0.0,
            priced=False,
            cost_source="unpriced",
            now=t0,
        )
        j, _ = eng.enqueue_job(space_id="sp-1", agent_id="ag-1", job_type="t", title="Next")
        self.assertIsNone(eng.claim_next_job(now=t0))
        self.assertEqual(eng.jobs[j.job_id].status, "blocked_budget")
        self.assertIn("unpriced", eng.jobs[j.job_id].error or "")

    def test_16_raising_limit_releases_parked_jobs_and_rearms_alerts(self) -> None:
        eng = GuardrailQueueEngine()
        t0 = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)
        eng.set_budget_policy(space_id="sp-1", amount_cents=1000)
        eng.record_usage(space_id="sp-1", agent_id="ag-1", usd_cost=10.50, now=t0)
        j, _ = eng.enqueue_job(space_id="sp-1", agent_id="ag-1", job_type="t", title="Parked")
        self.assertIsNone(eng.claim_next_job(now=t0))
        self.assertEqual(eng.jobs[j.job_id].status, "blocked_budget")

        # Operator raises limit to $25 -> parked job automatically released & claimed.
        policy, released = eng.set_budget_policy(space_id="sp-1", amount_cents=2500)
        self.assertEqual(released, 1)
        self.assertIsNone(policy.stopped_for)
        claimed = eng.claim_next_job(now=t0)
        self.assertIsNotNone(claimed)
        self.assertEqual(claimed.job_id, j.job_id)

    def test_17_combined_chaos_runaway_agent_under_budget_and_audit_trail(self) -> None:
        """Simulates a buggy agent spamming 20 identical + unique failing jobs under a $5 cap."""
        eng = GuardrailQueueEngine()
        t0 = datetime(2026, 12, 20, 9, 0, tzinfo=timezone.utc)
        eng.set_budget_policy(space_id="sp-chaos", amount_cents=500, warn_percent=80)

        # 10 duplicate retries must coalesce into 1 active job.
        for _ in range(10):
            eng.enqueue_job(space_id="sp-chaos", agent_id="ag-rogue", job_type="loop", title="Retry")
        self.assertEqual(len(eng.jobs), 1)
        first = next(iter(eng.jobs.values()))
        self.assertEqual(first.coalesced_count, 9)

        # Add 5 distinct jobs; runaway agent fails 3x costing $1.50 each ($4.50 = 90% -> warn + brake).
        for i in range(5):
            eng.enqueue_job(
                space_id="sp-chaos",
                agent_id="ag-rogue",
                job_type="loop",
                title=f"Unique {i}",
                idempotency_key=f"u-{i}",
            )
        executed = 0
        for _ in range(10):
            job = eng.claim_next_job(now=t0)
            if job is None:
                break
            executed += 1
            eng.record_usage(space_id="sp-chaos", agent_id="ag-rogue", usd_cost=1.50, now=t0)
            eng.record_job_outcome(job.job_id, "failed", error="tool loop", now=t0)

        # Brake MUST halt execution after exactly 3 failures, preventing full budget burn.
        self.assertEqual(executed, 3)
        self.assertEqual(eng.brakes["sp-chaos"].state, "open")
        alerts = eng.budget_alerts_due(now=t0)
        self.assertEqual([a["kind"] for a in alerts], ["warned"])
        # Audit chain recorded the brake opening cleanly with intact hashes.
        verify = eng.audit.verify_chain()
        self.assertTrue(verify.ok)
        self.assertGreaterEqual(verify.rows_checked, 1)


if __name__ == "__main__":
    unittest.main()
