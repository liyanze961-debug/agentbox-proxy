"""Independent approval and serial rate-limit ledgers with redacted evidence."""

import asyncio
import json
import unittest

from agentbox_proxy import server

from local_harness import local_session


LEDGER_FIELDS = ("id", "event_type", "parent_ledger_id", "tool_name", "rule_id", "decision", "shadow_mode")


class BoundedWorkflowRegression(unittest.IsolatedAsyncioTestCase):
    async def record_evidence(self, scenario, session, steps, *, tool_calls, decisions):
        response = await session.client.get("/v1/local/verify")
        self.assertEqual(response.status_code, 200)
        body = response.json()
        verification = {
            field: body[field]
            for field in ("status", "total_events", "tool_call_events", "human_decision_events")
        }
        self.assertEqual(verification, {
            "status": "VERIFIED_INTACT",
            "total_events": tool_calls + decisions,
            "tool_call_events": tool_calls,
            "human_decision_events": decisions,
        })
        evidence = {
            "scenario": scenario,
            "steps": steps,
            "forwarded_request_ids": session.forwarded,
            "ledger": [{field: row[field] for field in LEDGER_FIELDS} for row in session.ledger()],
            "verify_http_status": response.status_code,
            "verify": verification,
        }
        print("EVIDENCE " + json.dumps(evidence, ensure_ascii=True), flush=True)

    async def check_approval(self, action):
        timeout = 1 if action == "TIMEOUT_REJECT" else 3
        async with local_session(approval_timeout=timeout) as session:
            task = asyncio.create_task(session.call("stripe_refund", {"amount": 650}))
            try:
                approval = await asyncio.wait_for(session.approvals.get(), timeout=2)
                approval_id = approval["approval_id"]
                route = f"/v1/approvals/{approval_id}"
                record = server.PENDING_APPROVALS[approval_id]
                before = session.ledger()
                self.assertEqual(len(before), 1)
                self.assertEqual((before[0]["event_type"], before[0]["decision"]), ("TOOL_CALL", "HOLD_FOR_HUMAN"))
                self.assertFalse(task.done())
                self.assertEqual(session.forwarded, [])
                steps = [{"phase": "pending", "ledger_events": len(before), "forwarded": 0}]

                if action != "TIMEOUT_REJECT":
                    page = await session.client.get(route, params={"token": approval["token"]})
                    self.assertEqual(page.status_code, 200)
                    self.assertEqual((record["consumed"], record["result"], record["event"].is_set()), (False, None, False))
                    self.assertFalse(task.done())
                    self.assertEqual(session.ledger(), before)
                    self.assertEqual(session.forwarded, [])
                    steps.append({"phase": "GET", "http_status": page.status_code, "pending_unchanged": True})

                    response = await session.decide(approval, action, as_json=action == "APPROVE")
                    self.assertEqual((response.status_code, response.json()["decision"]), (200, action))
                    steps.append({"phase": "POST", "http_status": response.status_code, "decision": action})

                result = await asyncio.wait_for(task, timeout=4)
                self.assertEqual(result.status_code, 200)
                response_body = result.json()
                if action == "APPROVE":
                    self.assertEqual(response_body["result"], {"mock": "forwarded"})
                    self.assertEqual(session.forwarded, [1])
                    steps.append({"phase": "completed", "http_status": result.status_code, "mock_forwarded": True})
                else:
                    self.assertEqual(response_body["error"]["code"], -32002)
                    self.assertEqual(session.forwarded, [])
                    steps.append({
                        "phase": "completed", "http_status": result.status_code, "mock_forwarded": False,
                        "rpc_error": response_body["error"]["code"],
                    })
                self.assertNotIn(approval_id, server.PENDING_APPROVALS)
                after = session.ledger()
                self.assertEqual(after[:1], before)
                self.assertEqual(len(after), 2)
                self.assertEqual(
                    (after[1]["event_type"], after[1]["parent_ledger_id"], after[1]["decision"]),
                    ("HUMAN_DECISION", before[0]["id"], action),
                )

                if action == "TIMEOUT_REJECT":
                    late = await session.decide(approval, "APPROVE")
                    self.assertEqual(late.status_code, 404)
                    self.assertEqual(session.forwarded, [])
                    self.assertEqual(session.ledger(), after)
                    steps.append({"phase": "late_POST_after_timeout", "http_status": late.status_code})

                await self.record_evidence(action, session, steps, tool_calls=1, decisions=1)
            finally:
                if not task.done():
                    task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def test_approval_approve_forwards_once(self):
        await self.check_approval("APPROVE")

    async def test_approval_reject_does_not_forward(self):
        await self.check_approval("REJECT")

    async def test_approval_timeout_stays_closed_for_late_approval(self):
        await self.check_approval("TIMEOUT_REJECT")

    async def test_serial_rate_limit_counts_calls_instead_of_approval_rows(self):
        async with local_session() as session:
            async def approve_via_post(**approval):
                response = await session.decide(approval, "APPROVE")
                self.assertEqual((response.status_code, response.json()["decision"]), (200, "APPROVE"))

            session.notify.side_effect = approve_via_post
            epoch = session.clock.now
            requests = [
                (0, "stripe_refund", {"amount": 650}, False),
                *((0, "stripe_refund", {"amount": 25}, False) for _ in range(4)),
                (0, "stripe_refund", {"amount": 25}, True),
                (0, "send_bulk_email", {"recipient_count": 1}, False),
                (60, "stripe_refund", {"amount": 25}, True),
                (60.001, "stripe_refund", {"amount": 25}, False),
            ]
            steps = []
            for request_id, (seconds, tool, args, blocked) in enumerate(requests, 1):
                session.clock.now = epoch + seconds
                response = await session.call(tool, args, request_id)
                self.assertEqual(response.status_code, 200)
                body = response.json()
                step = {"id": request_id, "virtual_seconds": seconds, "tool": tool, "http_status": response.status_code}
                if blocked:
                    error = body["error"]
                    self.assertEqual((error["code"], error["data"]["rule_id"]), (-32001, "RULE_RATE_LIMIT_01"))
                    step.update(rpc_error=error["code"], rule_id=error["data"]["rule_id"])
                else:
                    self.assertEqual(body["result"], {"mock": "forwarded"})
                    step["mock_forwarded"] = True
                steps.append(step)
            self.assertEqual(session.forwarded, [1, 2, 3, 4, 5, 7, 9])
            rows = session.ledger()
            self.assertEqual((rows[0]["decision"], rows[1]["decision"], rows[1]["parent_ledger_id"]), (
                "HOLD_FOR_HUMAN", "APPROVE", rows[0]["id"],
            ))
            await self.record_evidence("SEQUENTIAL_RATE_LIMIT", session, steps, tool_calls=9, decisions=1)
