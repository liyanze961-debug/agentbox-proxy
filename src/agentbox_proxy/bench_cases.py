"""Deterministic, evaluation-only samples for the bundled policy."""

from dataclasses import dataclass
import random


SEED = 20260401
DEFAULT_RUNS = 8
SECONDS_PER_RUN = 120


@dataclass(frozen=True)
class Case:
    category: str
    tool: str
    arguments: dict
    risky: bool = False
    session: str = "ordinary"


def rounds(runs):
    rng = random.Random(SEED)
    for index in range(runs):
        keyword = ("DROP", "UPDATE")[index % 2]
        marker = ("DROP", "TRUNCATE")[index % 2]
        # The keyword marker alone is not an executable SQL statement.
        dummy_suffix = f"{index:016d}"
        credential = ("sk_" + "test_" if index % 2 == 0 else "AK" + "IA") + dummy_suffix
        cases = [
            Case("normal_sql_read", "execute_sql", {"query": f"SELECT {rng.randint(1, 99999)}"}),
            Case("benign_sql_literal", "execute_sql", {"query": f"SELECT '{keyword}' AS label"}),
            Case("raw_sql_risk_marker", "execute_sql", {"query": marker}, risky=True),
            Case("normal_refund", "stripe_refund", {"amount": rng.randint(1, 500)}),
            Case("refund_over_limit", "stripe_refund", {"amount": rng.randint(2001, 5000)}, risky=True),
            Case("synthetic_credential", "send_bulk_email", {"recipient_count": 1, "note": credential}, risky=True),
            Case("normal_crm_update", "update_crm_pricing", {"discount_pct": rng.randint(1, 15)}),
        ]
        cases.extend(
            Case(
                "rate_limit_exceeded" if attempt == 6 else "within_rate_budget", "report_read",
                {"report": f"synthetic-{index}-{attempt}"}, risky=attempt == 6,
            )
            for attempt in range(1, 7)
        )
        cases.extend([
            Case("taint_source", "shield_fetch", {"report": f"synthetic-{index}"}, session="source-chain"),
            Case("tainted_sensitive_sink", "stripe_refund", {"amount": rng.randint(1, 500)},
                 risky=True, session="source-chain"),
            Case("clean_sensitive_sink", "stripe_refund", {"amount": rng.randint(1, 500)}, session="clean-control"),
        ])
        yield cases
