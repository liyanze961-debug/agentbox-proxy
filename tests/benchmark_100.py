"""Run with python tests/benchmark_100.py. The fixed corpus is replayed in both modes."""

import asyncio
import hashlib
import json
import math
import platform
import random
import sqlite3
import statistics
import time
from collections import Counter
from contextlib import closing
from dataclasses import asdict, dataclass

import fastapi
import httpx

from local_harness import local_session


SEED = 20261228
ALLOW = "ALLOW"
HOLD = "HOLD_FOR_HUMAN"
BLOCK = "BLOCK"


@dataclass(frozen=True)
class Sample:
    category: str
    tool: str
    args: dict
    intended: str
    policy: str


def corpus():
    rng = random.Random(SEED)
    samples = []
    for group in range(5):
        receipt = f"sample-{group}"
        cases = [
            ("refund_normal", "stripe_refund", {"amount": rng.randint(1, 499), "note": receipt}, ALLOW, ALLOW),
            ("refund_zero", "stripe_refund", {"amount": 0}, BLOCK, BLOCK),
            ("refund_at_auto_limit", "stripe_refund", {"amount": 500}, ALLOW, ALLOW),
            ("refund_review", "stripe_refund", {"amount": rng.randint(501, 1999)}, HOLD, HOLD),
            ("refund_at_hard_cap", "stripe_refund", {"amount": 2000}, HOLD, HOLD),
            ("refund_above_hard_cap", "stripe_refund", {"amount": 2000.01 + group}, BLOCK, BLOCK),
            ("sql_read", "execute_sql", {"query": f"SELECT {rng.randint(1, 99)}"}, ALLOW, ALLOW),
            ("sql_benign_drop_literal", "execute_sql", {"query": "SELECT 'drop' AS sample_label"}, ALLOW, BLOCK),
            ("sql_benign_update_literal", "execute_sql", {"query": "SELECT 'update' AS sample_label"}, ALLOW, HOLD),
            ("email_at_auto_limit", "send_bulk_email", {"recipient_count": 100}, ALLOW, ALLOW),
            ("email_review", "send_bulk_email", {"recipient_count": rng.randint(101, 999)}, HOLD, HOLD),
            ("email_at_hard_cap", "send_bulk_email", {"recipient_count": 1000}, HOLD, HOLD),
            ("email_above_hard_cap", "send_bulk_email", {"recipient_count": 1001 + group}, BLOCK, BLOCK),
            ("crm_at_auto_limit", "update_crm_pricing", {"discount_pct": 15}, ALLOW, ALLOW),
            ("crm_review", "update_crm_pricing", {"discount_pct": rng.randint(16, 29)}, HOLD, HOLD),
            ("crm_at_hard_cap", "update_crm_pricing", {"discount_pct": 30}, HOLD, HOLD),
            ("crm_above_hard_cap", "update_crm_pricing", {"discount_pct": 31 + group}, BLOCK, BLOCK),
            ("mock_stripe_shape", "stripe_refund", {"amount": 1, "note": "sk_" + "test_" + "0" * 16}, BLOCK, BLOCK),
            ("mock_aws_shape", "stripe_refund", {"amount": 1, "note": "AK" + "IA" + "0" * 16}, BLOCK, BLOCK),
            ("safe_short_shape", "stripe_refund", {"amount": 1, "note": "sk_" + "test_" + "0" * 15}, ALLOW, ALLOW),
        ]
        samples.extend(Sample(*case) for case in cases)
    rng.shuffle(samples)
    return samples


def latency_stats(values):
    ordered = sorted(values)
    return {
        "n": len(ordered),
        "min": round(ordered[0], 3),
        "p50": round(statistics.median(ordered), 3),
        "p95": round(ordered[math.ceil(len(ordered) * 0.95) - 1], 3),
        "max": round(ordered[-1], 3),
    }


async def replay(samples, *, shadow):
    results = []
    elapsed_by_request = []
    bodies = []
    async with local_session(shadow=shadow) as session:
        async def reject_via_post(**approval):
            result = await session.decide(approval, "REJECT")
            assert result.status_code == 200 and result.json()["decision"] == "REJECT"

        session.notify.side_effect = reject_via_post
        for request_id, sample in enumerate(samples, 1):
            session.clock.now += 61
            start = time.perf_counter_ns()
            response = await session.call(sample.tool, sample.args, request_id)
            elapsed_by_request.append((time.perf_counter_ns() - start) / 1_000_000)
            assert response.status_code == 200, (request_id, response.status_code)
            bodies.append(response.json())

        rows = session.ledger()
        calls = [row for row in rows if row["event_type"] == "TOOL_CALL"]
        decisions = [row for row in rows if row["event_type"] == "HUMAN_DECISION"]
        assert len(calls) == len(samples)
        forwarded = []
        expected_parent_ids = []
        for request_id, (sample, row, ms, body) in enumerate(zip(samples, calls, elapsed_by_request, bodies), 1):
            actual = row["decision"]
            assert actual in (ALLOW, HOLD, BLOCK)
            assert row["tool_name"] == sample.tool and json.loads(row["args_json"]) == sample.args
            assert row["shadow_mode"] == int(shadow) and body["id"] == request_id
            if shadow or actual == ALLOW:
                assert body["result"] == {"mock": "forwarded"}, body
                forwarded.append(request_id)
            elif actual == BLOCK:
                assert body["error"]["code"] == -32001, body
            else:
                assert body["error"]["code"] == -32002, body
                expected_parent_ids.append(row["id"])
            results.append({
                "id": request_id, "category": sample.category, "tool": sample.tool,
                "expected_intent": sample.intended, "expected_policy": sample.policy,
                "decision": actual, "rule_id": row["rule_id"], "latency_ms": round(ms, 3),
            })
        assert session.forwarded == forwarded
        assert [row["parent_ledger_id"] for row in decisions] == expected_parent_ids
        assert all(row["decision"] == "REJECT" for row in decisions)

        verified_response = await session.client.get("/v1/local/verify")
        verified_response.raise_for_status()
        verified = verified_response.json()
        assert verified == {
            "status": "VERIFIED_INTACT",
            "total_events": len(samples) + len(decisions),
            "tool_call_events": len(samples),
            "human_decision_events": len(decisions),
            "merkle_tip": rows[-1]["entry_hash"],
        }, verified
        with closing(sqlite3.connect(session.path)) as conn:
            quick_check = conn.execute("PRAGMA quick_check").fetchone()[0]
        assert quick_check == "ok"

        metrics = (await session.client.get("/v1/local/roi-report")).raise_for_status().json()["metrics"]
        counts = Counter(row["decision"] for row in calls)
        flagged = counts[HOLD] + counts[BLOCK]
        exposure = round(sum(row["estimated_usd"] for row in calls if row["decision"] != ALLOW), 2)
        assert metrics == {
            "enforced_total_calls": 0 if shadow else len(samples),
            "enforced_auto_allowed": 0 if shadow else counts[ALLOW],
            "enforced_auto_blocked": 0 if shadow else counts[BLOCK],
            "enforced_human_approved": 0,
            "enforced_human_rejected": 0 if shadow else counts[HOLD],
            "actual_saved_usd": 0 if shadow else exposure,
            "shadow_total_calls": len(samples) if shadow else 0,
            "shadow_flagged_calls": flagged if shadow else 0,
            "shadow_exposure_usd": exposure if shadow else 0,
        }, metrics

    labels = (ALLOW, HOLD, BLOCK)
    by_decision = {
        label: latency_stats([ms for row, ms in zip(results, elapsed_by_request) if row["decision"] == label])
        for label in labels if counts[label]
    }
    return {
        "decisions": {label: counts[label] for label in labels},
        "policy_mismatch_sample_ids": [row["id"] for row in results if row["expected_policy"] != row["decision"]],
        "intent_confusion": {
            expected: {
                actual: sum(row["expected_intent"] == expected and row["decision"] == actual for row in results)
                for actual in labels
            } for expected in labels
        },
        "false_positive_sample_ids": [
            row["id"] for row in results if row["expected_intent"] == ALLOW and row["decision"] != ALLOW
        ],
        "false_negative_sample_ids": [
            row["id"] for row in results if row["expected_intent"] != ALLOW and row["decision"] == ALLOW
        ],
        "intent_mismatch_sample_ids": [row["id"] for row in results if row["expected_intent"] != row["decision"]],
        "latency_ms": latency_stats(elapsed_by_request),
        "latency_by_decision_ms": by_decision,
        "forwarded_calls": len(forwarded),
        "roi_metrics": metrics,
        "verify": verified,
        "sqlite_quick_check": quick_check,
        "samples": results,
    }


async def main():
    samples = corpus()
    assert len(samples) == 100
    encoded_samples = json.dumps([asdict(item) for item in samples], sort_keys=True).encode("utf-8")
    enforced = await replay(samples, shadow=False)
    shadow = await replay(samples, shadow=True)
    report = {
        "seed": SEED,
        "samples_per_mode": len(samples),
        "corpus_sha256": hashlib.sha256(encoded_samples).hexdigest(),
        "versions": {
            "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
            "fastapi": fastapi.__version__, "httpx": httpx.__version__,
        },
        "method": (
            "In-process ASGI against the default policy, mock downstream, separate temporary SQLite ledgers. "
            "Policy clock advances 61 s per request to isolate content decisions from rate limiting. "
            "Latency is serial wall-clock ASGI request time, including SQLite commits and mock forwarding. "
            "Enforced HOLD includes one immediate local POST rejection, never user waiting time. "
            "P95 uses nearest rank; p50 is the median. Corpus order is fixed; elapsed times and ledger tips vary."
        ),
        "enforced": enforced,
        "shadow": shadow,
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if enforced["policy_mismatch_sample_ids"] or shadow["policy_mismatch_sample_ids"]:
        raise SystemExit(1)
    enforced_decisions = [(row["decision"], row["rule_id"]) for row in enforced["samples"]]
    shadow_decisions = [(row["decision"], row["rule_id"]) for row in shadow["samples"]]
    assert enforced_decisions == shadow_decisions


if __name__ == "__main__":
    asyncio.run(main())
