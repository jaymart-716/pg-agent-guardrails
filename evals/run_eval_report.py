"""Reproducible safety eval scorecard runner for pg-agent-guardrails.

Executes the full chaos & safety eval suite and emits a structured summary table
(plus optional JSON output) suitable for CI artifacts or safety reports.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import time
import unittest


def run_evals(json_out: Path | None = None) -> int:
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=str(Path(__file__).parent), pattern="test_*.py")
    results: list[dict[str, object]] = []

    def flatten(s: unittest.TestSuite) -> list[unittest.TestCase]:
        cases: list[unittest.TestCase] = []
        for item in s:
            if isinstance(item, unittest.TestSuite):
                cases.extend(flatten(item))
            else:
                cases.append(item)
        return cases

    cases = flatten(suite)
    passed = 0
    for case in cases:
        t0 = time.perf_counter()
        res = unittest.TestResult()
        case.run(res)
        ms = round((time.perf_counter() - t0) * 1000, 2)
        ok = res.wasSuccessful()
        if ok:
            passed += 1
        err_msg = ""
        if res.failures:
            err_msg = res.failures[0][1].splitlines()[-1]
        elif res.errors:
            err_msg = res.errors[0][1].splitlines()[-1]
        results.append(
            {
                "suite": case.__class__.__name__,
                "scenario": case._testMethodName,
                "status": "PASS" if ok else "FAIL",
                "duration_ms": ms,
                "error": err_msg,
            }
        )

    total = len(cases)
    print(f"# pg-agent-guardrails Safety Eval Scorecard ({passed}/{total} PASS)\n")
    print("| Suite | Scenario | Status | Time (ms) |")
    print("| :--- | :--- | :---: | ---: |")
    for r in results:
        print(f"| `{r['suite']}` | `{r['scenario']}` | **{r['status']}** | {r['duration_ms']:.2f} |")

    if json_out is not None:
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "passed": passed,
            "total": total,
            "pass_rate": round(passed / total, 4) if total else 0.0,
            "scenarios": results,
        }
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"\nWrote JSON scorecard to {json_out}")

    return 0 if passed == total else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run pg-agent-guardrails safety eval scorecard.")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional JSON output path.")
    args = parser.parse_args()
    raise SystemExit(run_evals(args.json_out))
