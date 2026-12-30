"""Offline policy benchmark with a disposable SQLite WAL ledger."""

from collections import Counter
from contextlib import closing
import json
import math
from pathlib import Path
import sqlite3
import statistics
from tempfile import TemporaryDirectory
import time

from agentbox_proxy import bench_cases, server, taint


def run_benchmark(runs):
    if runs < 1:
        raise ValueError("runs must be a positive integer")

    policy = server.load_policy(server.DEFAULT_POLICY_FILE)
    policy.update(taint_sources=["shield_fetch"], taint_sensitive_sinks=["stripe_refund"])
    taint_policy = taint.Policy.from_yaml(policy)
    counts = Counter()
    rules = Counter()
    categories = Counter()
    samples_ns = []
    risky = benign = intercepted = false_positives = 0

    with TemporaryDirectory(prefix="agentbox-bench-") as directory:
        db_path = str(Path(directory) / "bench.db")
        server.init_db(db_path)
        for round_id, cases in enumerate(bench_cases.rounds(runs)):
            sessions = {}
            for offset, case in enumerate(cases):
                session = sessions.get(case.session)
                if session is None:
                    session = taint.Session(audit_id=f"bench-{round_id}-{case.session}")
                    sessions[case.session] = session
                now = 1_700_000_000 + round_id * bench_cases.SECONDS_PER_RUN + offset
                with server.ledger_transaction(db_path) as conn:
                    started = time.perf_counter_ns()
                    verdict = server.evaluate_policy_from_yaml(conn, case.tool, case.arguments, policy, now=now)
                    (decision, rule, reason, exposure), metadata = taint.assess(
                        taint_policy, session, case.tool, verdict,
                    )
                    samples_ns.append(time.perf_counter_ns() - started)

                    args_json = json.dumps({"corpus": "synthetic-v1", "category": case.category})
                    server.append_ledger_entry_sync(
                        conn, ts=now, event_type="TOOL_CALL", parent_ledger_id=None,
                        tool_name=case.tool, args_json=taint.audit_arguments(args_json, metadata, fixed=True),
                        estimated_usd=exposure, rule_id=rule, decision=decision, reason=reason, shadow_mode=0,
                    )
                if metadata and metadata["transition"]:
                    session.tainted = True
                counts[decision] += 1
                rules[rule] += 1
                categories[case.category] += 1
                held = decision in ("BLOCK", "HOLD_FOR_HUMAN")
                if case.risky:
                    risky += 1
                    intercepted += held
                else:
                    benign += 1
                    false_positives += held

        with closing(sqlite3.connect(db_path)) as conn:
            journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            verified = server.verify_ledger(conn)
        if journal_mode != "wal" or verified["total_events"] != len(samples_ns):
            raise RuntimeError("Benchmark ledger did not match the evaluated calls")

    ordered = sorted(samples_ns)
    return {
        "corpus": "synthetic-v1",
        "seed": bench_cases.SEED,
        "runs": runs,
        "total_samples": len(samples_ns),
        "risky_samples": risky,
        "risky_intercepted": intercepted,
        "attack_block_rate_pct": round(100 * intercepted / risky, 2),
        "benign_samples": benign,
        "benign_false_positives": false_positives,
        "false_positive_rate_pct": round(100 * false_positives / benign, 2),
        "decision_counts": dict(counts),
        "rule_hits": dict(rules),
        "category_counts": dict(categories),
        "decision_latency_ms": {
            "p50": round(statistics.median(ordered) / 1_000_000, 3),
            "p95": round(ordered[math.ceil(len(ordered) * 0.95) - 1] / 1_000_000, 3),
        },
        "measurement": {
            "intercepted": "BLOCK or HOLD_FOR_HUMAN at the policy layer",
            "latency": "policy evaluation, SQLite rate-history read and taint decision; excludes audit writes and I/O outside that evaluation",
            "execution": "evaluation only; no tools were called",
        },
        "journal_mode": journal_mode,
        "ledger": verified,
    }
