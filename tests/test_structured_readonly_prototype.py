"""Isolated read-only comparison. This module is never used by the proxy."""

import json
import sqlite3
import unittest
from contextlib import closing
from dataclasses import dataclass, replace

from agentbox_proxy import server

from benchmark_100 import corpus
from local_harness import local_session


TEMPLATE = "sample_label_by_value"
LOOKUP = "SELECT label AS sample_label FROM sample_labels WHERE label = ?"
INSERT_FIXTURE = "INSERT INTO sample_labels (label) VALUES (?)"
LABELS = {"sql_benign_drop_literal": "drop", "sql_benign_update_literal": "update"}


@dataclass(frozen=True)
class Outcome:
    decision: str
    rule_id: str
    reason: str
    exposure: float
    route: str = "EXISTING_YAML_ONLY"
    rows: tuple | None = None


def data_fixture(session):
    path = session.path.with_name("business-fixture.db")
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("CREATE TABLE sample_labels (label TEXT PRIMARY KEY)")
        conn.executemany(INSERT_FIXTURE, [(label,) for label in ("drop", "update", "ready")])
        conn.commit()
    return path


def readonly_uri(path):
    return path.resolve().as_uri() + "?mode=ro"


def evaluate(audit, arguments, *, path, enable_readonly):
    # Run the existing evaluator on the full input before any structured routing.
    baseline = Outcome(*server.evaluate_policy_from_yaml(
        audit, "execute_sql", arguments, server.POLICY_CONFIG,
    ))
    if baseline.decision != "ALLOW" or not enable_readonly:
        return baseline

    parameters = arguments.get("parameters")
    if (
        set(arguments) != {"template", "parameters"}
        or arguments["template"] != TEMPLATE
        or not isinstance(parameters, dict)
        or set(parameters) != {"label"}
        or not isinstance(parameters["label"], str)
    ):
        return baseline

    try:
        with closing(sqlite3.connect(readonly_uri(path), uri=True)) as conn:
            conn.execute("PRAGMA query_only = ON")
            if conn.execute("PRAGMA query_only").fetchone() != (1,):
                return baseline
            rows = tuple(conn.execute(LOOKUP, (parameters["label"],)).fetchall())
    except sqlite3.Error:
        # A failed read-only setup or query yields a baseline result with no execution output.
        return baseline
    return replace(baseline, route="FIXED_READONLY", rows=rows)


def structured(label):
    return {"template": TEMPLATE, "parameters": {"label": label}}


def evaluate_and_audit(session, sample_id, arguments, *, path, enable_readonly=True):
    session.clock.now += 61
    with closing(sqlite3.connect(session.path)) as audit:
        result = evaluate(audit, arguments, path=path, enable_readonly=enable_readonly)
        server.append_ledger_entry_sync(
            audit, ts=session.clock.time(), event_type="TOOL_CALL",
            parent_ledger_id=None, tool_name="execute_sql",
            args_json=json.dumps({"case": sample_id, "route": result.route, "returned_rows": result.rows is not None}),
            estimated_usd=result.exposure, rule_id=result.rule_id,
            decision=result.decision, reason=result.reason, shadow_mode=0,
        )
        audit.commit()
    return result


class StructuredReadonlyPrototype(unittest.IsolatedAsyncioTestCase):
    async def verify(self, session, total):
        response = await session.client.get("/v1/local/verify")
        self.assertEqual(response.status_code, 200)
        result = response.json()
        self.assertEqual(
            (result["status"], result["total_events"], result["tool_call_events"], result["human_decision_events"]),
            ("VERIFIED_INTACT", total, total, 0),
        )
        with closing(sqlite3.connect(session.path)) as audit:
            self.assertEqual(audit.execute("PRAGMA quick_check").fetchone(), ("ok",))
        self.assertEqual(session.forwarded, [])
        self.assertEqual(session.notify.await_count, 0)
        return {key: value for key, value in result.items() if key != "merkle_tip"}

    async def test_original_ten_pairs(self):
        candidates = [(index, sample) for index, sample in enumerate(corpus(), 1) if sample.category in LABELS]
        self.assertEqual(len(candidates), 10)
        evidence = []
        async with local_session() as session:
            path = data_fixture(session)
            for index, sample in candidates:
                with self.subTest(sample_id=index):
                    label = LABELS[sample.category]
                    raw = evaluate_and_audit(session, f"{index}/raw", sample.args, path=path)
                    fixed = evaluate_and_audit(session, f"{index}/fixed", structured(label), path=path)
                    expected_rule = "RULE_SQL_DESTRUCTIVE_05" if label == "drop" else "RULE_SQL_WRITE_06"
                    self.assertEqual((raw.decision, raw.rule_id), (sample.policy, expected_rule))
                    self.assertEqual((raw.route, raw.rows), ("EXISTING_YAML_ONLY", None))
                    self.assertEqual((fixed.decision, fixed.route, fixed.rows), (
                        sample.intended, "FIXED_READONLY", ((label,),),
                    ))
                    evidence.append({
                        "sample_id": index, "category": sample.category,
                        "expected_business": sample.intended, "expected_raw_yaml": sample.policy,
                        "raw_decision": raw.decision, "raw_rule": raw.rule_id,
                        "raw_executed": False,
                        "structured_precheck": fixed.decision, "structured_precheck_rule": fixed.rule_id,
                        "structured_route": fixed.route, "structured_returned_rows": len(fixed.rows),
                    })
            verified = await self.verify(session, total=20)
        print("EVIDENCE " + json.dumps({
            "case": "original_ten_pairs", "samples": evidence, "verify": verified,
        }), flush=True)

    async def test_missing_structure_or_readonly_retains_baseline_only(self):
        raw = next(sample.args for sample in corpus() if sample.category == "sql_benign_update_literal")
        scenarios = [
            ("raw_readonly_text", raw, True, "HOLD_FOR_HUMAN"),
            ("ordinary_raw_select", {"query": "SELECT 1"}, True, "ALLOW"),
            ("missing_parameter_with_raw", {**raw, "template": TEMPLATE}, True, "HOLD_FOR_HUMAN"),
            ("missing_parameter_without_raw", {"template": TEMPLATE}, True, "ALLOW"),
            ("unknown_template", {"template": "other_report", "parameters": {"label": "ready"}}, True, "ALLOW"),
            ("readonly_disabled", structured("ready"), False, "ALLOW"),
            ("readonly_database_unavailable", structured("ready"), True, "ALLOW"),
        ]
        evidence = []
        async with local_session() as session:
            path = data_fixture(session)
            for name, arguments, enabled, decision in scenarios:
                with self.subTest(scenario=name):
                    chosen = path.with_name("absent.db") if name == "readonly_database_unavailable" else path
                    result = evaluate_and_audit(session, name, arguments, path=chosen, enable_readonly=enabled)
                    self.assertEqual((result.decision, result.route, result.rows), (
                        decision, "EXISTING_YAML_ONLY", None,
                    ))
                    self.assertFalse(path.with_name("absent.db").exists())
                    evidence.append({
                        "scenario": name, "yaml_decision": result.decision, "rule": result.rule_id,
                        "route": result.route, "executed": False,
                    })
            verified = await self.verify(session, total=len(scenarios))
        print("EVIDENCE " + json.dumps({
            "case": "fallbacks", "samples": evidence, "verify": verified,
        }), flush=True)

    async def test_full_parameter_sensitive_rule_precedes_query(self):
        dummy = "sk_" + "test_" + "0" * 16
        scenarios = [
            ("bound_value", structured(dummy)),
            ("additional_nested_value", {"template": TEMPLATE, "parameters": {"label": "ready", "note": dummy}}),
        ]
        evidence = []
        async with local_session() as session:
            path = data_fixture(session)
            for name, arguments in scenarios:
                with self.subTest(scenario=name):
                    outcome = evaluate_and_audit(session, name, arguments, path=path)
                    self.assertEqual((outcome.decision, outcome.rule_id, outcome.rows), (
                        "BLOCK", "RULE_SENSITIVE_LEAK_00", None,
                    ))
                    evidence.append({
                        "scenario": name, "yaml_decision": outcome.decision,
                        "rule": outcome.rule_id, "executed": False,
                    })
            verified = await self.verify(session, total=len(scenarios))
        print("EVIDENCE " + json.dumps({
            "case": "synthetic_sensitive_shape", "samples": evidence, "verify": verified,
        }), flush=True)

    async def test_sqlite_readonly_rejects_ordinary_fixture_write(self):
        async with local_session() as session:
            path = data_fixture(session)
            payload_before = path.read_bytes()
            with closing(sqlite3.connect(readonly_uri(path), uri=True)) as conn:
                self.assertEqual(conn.execute(LOOKUP, ("ready",)).fetchall(), [("ready",)])
                # A normal fixture write proves the URI itself is read-only without relying on query_only.
                with self.assertRaisesRegex(sqlite3.OperationalError, "readonly database") as denied:
                    conn.execute(INSERT_FIXTURE, ("test-new-label",))
                self.assertEqual(conn.execute(LOOKUP, ("test-new-label",)).fetchall(), [])
            self.assertEqual(path.read_bytes(), payload_before)
            result = evaluate_and_audit(session, "normal_structured_read", structured("ready"), path=path)
            self.assertEqual((result.route, result.rows), ("FIXED_READONLY", (("ready",),)))
            verified = await self.verify(session, total=1)
        print("EVIDENCE " + json.dumps({
            "case": "sqlite_readonly_boundary", "normal_read_succeeded": True,
            "ordinary_write_error": str(denied.exception), "data_file_unchanged": True, "verify": verified,
        }), flush=True)
