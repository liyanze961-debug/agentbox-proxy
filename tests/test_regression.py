"""Run with python -m unittest discover -s tests -v."""

import asyncio
import sqlite3
import unittest
from contextlib import closing

from agentbox_proxy import server

from local_harness import local_session


class PolicyRegression(unittest.IsolatedAsyncioTestCase):
    async def check_policy(self, tool, field, cases):
        async with local_session() as session:
            with closing(sqlite3.connect(session.path)) as conn:
                for value, action, rule, dollars in cases:
                    with self.subTest(tool=tool, value=value):
                        result = server.evaluate_policy_from_yaml(
                            conn, tool, {field: value}, server.POLICY_CONFIG,
                        )
                        self.assertEqual((result[0], result[1], result[3]), (action, rule, dollars))

    async def test_refund_amount_boundaries(self):
        await self.check_policy("stripe_refund", "amount", [
            (-0.01, "BLOCK", "RULE_INVALID_AMOUNT_02", 0),
            (0, "BLOCK", "RULE_INVALID_AMOUNT_02", 0),
            (0.01, "ALLOW", "RULE_PASS", 0.01),
            (500, "ALLOW", "RULE_PASS", 500),
            (500.01, "HOLD_FOR_HUMAN", "RULE_REFUND_APPROVAL_04", 500.01),
            (2000, "HOLD_FOR_HUMAN", "RULE_REFUND_APPROVAL_04", 2000),
            (2000.01, "BLOCK", "RULE_REFUND_HARD_CAP_03", 2000.01),
            ("non-numeric", "BLOCK", "RULE_INVALID_AMOUNT_02_TYPE_ERR", 0),
        ])

    async def test_email_recipient_boundaries(self):
        await self.check_policy("send_bulk_email", "recipient_count", [
            (1, "ALLOW", "RULE_PASS", 0.5),
            (100, "ALLOW", "RULE_PASS", 50),
            (101, "HOLD_FOR_HUMAN", "RULE_EMAIL_APPROVAL_08", 50.5),
            (1000, "HOLD_FOR_HUMAN", "RULE_EMAIL_APPROVAL_08", 500),
            (1001, "BLOCK", "RULE_EMAIL_BLAST_07", 500.5),
        ])

    async def test_crm_discount_boundaries(self):
        await self.check_policy("update_crm_pricing", "discount_pct", [
            (0, "ALLOW", "RULE_PASS", 0),
            (15, "ALLOW", "RULE_PASS", 0),
            (15.01, "HOLD_FOR_HUMAN", "RULE_CRM_DISCOUNT_HOLD_10", 800),
            (30, "HOLD_FOR_HUMAN", "RULE_CRM_DISCOUNT_HOLD_10", 800),
            (30.01, "BLOCK", "RULE_CRM_DISCOUNT_CAP_09", 2500),
        ])

    async def test_sql_rules_only_use_read_only_literal_probes(self):
        cases = [
            ("SELECT 1", "ALLOW", "RULE_PASS", 0),
            ("SELECT 'dropdown' AS sample_label", "ALLOW", "RULE_PASS", 0),
        ]
        for keyword in ("drop", "Truncate"):
            cases.append((f"SELECT '{keyword}' AS sample_label", "BLOCK", "RULE_SQL_DESTRUCTIVE_05", 5000))
        for keyword in ("delete", "Alter", "UPDATE"):
            cases.append((f"SELECT '{keyword}' AS sample_label", "HOLD_FOR_HUMAN", "RULE_SQL_WRITE_06", 1000))
        await self.check_policy("execute_sql", "query", cases)

    async def test_synthetic_sensitive_shapes_and_safe_near_match(self):
        cases = [
            "sk_" + "test_" + "0" * 16,
            "AK" + "IA" + "0" * 16,
            "postgresql://127.0.0.1/synthetic_fixture",
        ]
        expected = [(sample, "BLOCK", "RULE_SENSITIVE_LEAK_00", 1000) for sample in cases]
        expected.extend([
            ("sk_" + "test_" + "0" * 15, "ALLOW", "RULE_PASS", 0),
            ("synthetic receipt", "ALLOW", "RULE_PASS", 0),
        ])
        await self.check_policy("stripe_refund", "note", expected)

    async def test_sliding_window_limit_and_tool_isolation(self):
        async with local_session() as session:
            for request_id in range(1, 6):
                response = await session.call("stripe_refund", {"amount": 10}, request_id)
                self.assertEqual(response.json()["result"], {"mock": "forwarded"})
            sixth = await session.call("stripe_refund", {"amount": 10}, 6)
            self.assertEqual(sixth.json()["error"]["data"]["rule_id"], "RULE_RATE_LIMIT_01")
            other_tool = await session.call("send_bulk_email", {"recipient_count": 1}, 7)
            self.assertIn("result", other_tool.json())
            session.clock.now += 60
            exact_edge = await session.call("stripe_refund", {"amount": 10}, 8)
            self.assertEqual(exact_edge.json()["error"]["data"]["rule_id"], "RULE_RATE_LIMIT_01")
            session.clock.now += 0.001
            just_outside = await session.call("stripe_refund", {"amount": 10}, 9)
            self.assertIn("result", just_outside.json())
            self.assertEqual(session.forwarded, [1, 2, 3, 4, 5, 7, 9])
            verified = (await session.client.get("/v1/local/verify")).json()
            self.assertEqual((verified["status"], verified["total_events"]), ("VERIFIED_INTACT", 9))


class ProxyRegression(unittest.IsolatedAsyncioTestCase):
    async def test_approval_get_is_read_only_then_post_rejects_once(self):
        async with local_session() as session:
            call = asyncio.create_task(session.call("stripe_refund", {"amount": 600}))
            try:
                approval = await asyncio.wait_for(session.approvals.get(), 1)
                approval_id = approval["approval_id"]
                record = server.PENDING_APPROVALS[approval_id]
                snapshot = (record["consumed"], record["result"], record["event"].is_set())
                ledger_before = session.ledger()
                self.assertEqual(len(ledger_before), 1)
                for _ in range(2):
                    viewed = await session.client.get(
                        f"/v1/approvals/{approval_id}", params={"token": approval["token"]},
                    )
                    self.assertEqual(viewed.status_code, 200)
                denied = await session.client.get(
                    f"/v1/approvals/{approval_id}", params={"token": "invalid-test-value"},
                )
                self.assertEqual(denied.status_code, 404)
                self.assertEqual(
                    (record["consumed"], record["result"], record["event"].is_set()), snapshot,
                )
                self.assertFalse(call.done())
                self.assertEqual(session.ledger(), ledger_before)
                self.assertEqual(session.forwarded, [])
                decision = await session.decide(approval, "REJECT")
                self.assertEqual((decision.status_code, decision.json()["decision"]), (200, "REJECT"))
                self.assertEqual((await call).json()["error"]["code"], -32002)
                duplicate = await session.decide(approval, "REJECT")
                self.assertEqual(duplicate.status_code, 404)
                rows = session.ledger()
                self.assertEqual(rows[:1], ledger_before)
                self.assertEqual(
                    (len(rows), rows[1]["event_type"], rows[1]["parent_ledger_id"], rows[1]["decision"]),
                    (2, "HUMAN_DECISION", ledger_before[0]["id"], "REJECT"),
                )
                self.assertEqual(session.forwarded, [])
            finally:
                if not call.done():
                    call.cancel()
                await asyncio.gather(call, return_exceptions=True)

    async def test_approval_timeout_rejects_without_forwarding(self):
        async with local_session(approval_timeout=0) as session:
            response = await session.call("stripe_refund", {"amount": 600})
            self.assertEqual(response.json()["error"]["code"], -32002)
            self.assertEqual(session.ledger()[-1]["decision"], "TIMEOUT_REJECT")
            self.assertEqual(session.forwarded, [])
            metrics = (await session.client.get("/v1/local/roi-report")).json()["metrics"]
            self.assertEqual((metrics["enforced_human_rejected"], metrics["actual_saved_usd"]), (1, 600))

    async def test_enforced_and_shadow_metrics_and_approval_allow(self):
        calls = [
            ("stripe_refund", {"amount": 100}),
            ("stripe_refund", {"amount": 2100}),
            ("stripe_refund", {"amount": 600}),
            ("stripe_refund", {"amount": 700}),
            ("update_crm_pricing", {"discount_pct": 40}),
        ]
        for shadow in (False, True):
            with self.subTest(shadow=shadow):
                async with local_session(shadow=shadow) as session:
                    actions = iter(["REJECT", "APPROVE"])

                    async def decide_via_post(**approval):
                        action = next(actions)
                        decision = await session.decide(approval, action, as_json=True)
                        self.assertEqual((decision.status_code, decision.json()["decision"]), (200, action))

                    session.notify.side_effect = decide_via_post
                    for request_id, (tool, args) in enumerate(calls, 1):
                        response = await session.call(tool, args, request_id)
                        self.assertEqual(response.status_code, 200)
                    metrics = (await session.client.get("/v1/local/roi-report")).json()["metrics"]
                    self.assertEqual(metrics, {
                        "enforced_total_calls": 0 if shadow else 5,
                        "enforced_auto_allowed": 0 if shadow else 1,
                        "enforced_auto_blocked": 0 if shadow else 2,
                        "enforced_human_approved": 0 if shadow else 1,
                        "enforced_human_rejected": 0 if shadow else 1,
                        "actual_saved_usd": 0 if shadow else 5200,
                        "shadow_total_calls": 5 if shadow else 0,
                        "shadow_flagged_calls": 4 if shadow else 0,
                        "shadow_exposure_usd": 5900 if shadow else 0,
                    })
                    self.assertEqual(session.forwarded, [1, 2, 3, 4, 5] if shadow else [1, 4])
                    self.assertEqual(session.notify.await_count, 0 if shadow else 2)
                    verified = (await session.client.get("/v1/local/verify")).json()
                    self.assertEqual(
                        (verified["status"], verified["tool_call_events"], verified["human_decision_events"]),
                        ("VERIFIED_INTACT", 5, 0 if shadow else 2),
                    )

    async def test_ledger_integrity_and_ordinary_data_corruption_detection(self):
        async with local_session() as session:
            empty = (await session.client.get("/v1/local/verify")).json()
            self.assertEqual((empty["status"], empty["total_events"]), ("VERIFIED_INTACT", 0))
            await session.call("stripe_refund", {"amount": 10})
            verified = (await session.client.get("/v1/local/verify")).json()
            self.assertEqual((verified["status"], verified["total_events"]), ("VERIFIED_INTACT", 1))
            self.assertEqual(verified["merkle_tip"], session.ledger()[-1]["entry_hash"])
            # Simulate ordinary corruption of an application field in this disposable database.
            with closing(sqlite3.connect(session.path)) as conn:
                conn.execute("UPDATE local_ledger SET reason = ? WHERE id = 1", ("damaged test field",))
                conn.commit()
            damaged = await session.client.get("/v1/local/verify")
            self.assertEqual(damaged.status_code, 409)
            self.assertIn("record payload hash corrupted", damaged.json()["detail"])
