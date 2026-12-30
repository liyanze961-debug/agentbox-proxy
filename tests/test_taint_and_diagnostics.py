"""Local synthetic checks for session tracking, diagnostics and egress."""

import asyncio
from contextlib import asynccontextmanager, closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

import yaml
from fastapi.responses import JSONResponse

from agentbox_proxy import server, taint

from local_harness import local_session
import test_stdio_wrap as stdio_fixture


def policy_file(directory):
    policy = server.load_policy(server.DEFAULT_POLICY_FILE)
    policy.update(taint_sources=["shield_fetch"], taint_sensitive_sinks=["stripe_refund"])
    path = directory / "policy.yaml"
    path.write_text(yaml.safe_dump(policy), encoding="utf-8")
    return path


@asynccontextmanager
async def tracked_http(shadow=False):
    async with local_session(shadow=shadow) as session:
        server.configure_runtime(
            host="127.0.0.1", port=8000,
            downstream_mcp_url="http://127.0.0.1:9000/mcp",
            public_base_url="http://127.0.0.1:8000", feishu_webhook_url="",
            shadow_mode=shadow, approval_timeout_sec=2,
            db_path=str(session.path), policy_path=str(policy_file(session.path.parent)),
        )
        yield session


async def http_call(session, request_id, tool, arguments, token=None):
    return await session.client.post(
        "/mcp", json=stdio_fixture.request(request_id, tool, **arguments),
        headers={taint.SESSION_HEADER: token} if token else None,
    )


async def initialize(session, request_id):
    response = await session.client.post(
        "/mcp", json={"jsonrpc": "2.0", "id": request_id, "method": "initialize"},
    )
    return response.headers[taint.SESSION_HEADER]


class TaintHttp(unittest.IsolatedAsyncioTestCase):
    async def test_proxy_session_keeps_downstream_identifier_separate(self):
        seen = []

        async def downstream(body, headers):
            seen.append(headers.get(taint.SESSION_HEADER))
            opts = {"headers": {taint.SESSION_HEADER: "synthetic-downstream-id"}} if body["method"] == "initialize" else {}
            return JSONResponse({"jsonrpc": "2.0", "id": body["id"], "result": {}}, **opts)

        with patch.object(server, "forward_to_downstream", downstream):
            async with tracked_http() as session:
                token = await initialize(session, 1)
                self.assertNotEqual(token, "synthetic-downstream-id")
                await http_call(session, 2, "shield_fetch", {}, token)
            self.assertEqual(seen, [None, "synthetic-downstream-id"])

    async def test_cross_tool_taint_escalates_only_the_observed_session(self):
        async with tracked_http() as session:
            first, clean = await initialize(session, 1), await initialize(session, 2)
            self.assertNotEqual(first, clean)

            async def reject(**approval):
                self.assertEqual((await session.decide(approval, "REJECT")).status_code, 200)

            session.notify.side_effect = reject
            result = await http_call(session, 3, "shield_fetch", {"resource": "synthetic-report"}, first)
            self.assertIn("result", result.json())
            result = await http_call(session, 4, "stripe_refund", {"amount": 25}, clean)
            self.assertIn("result", result.json())
            result = await http_call(session, 5, "stripe_refund", {"amount": 25}, first)
            self.assertEqual(
                (result.json()["error"]["code"], result.json()["error"]["data"]["rule_id"]),
                (-32002, taint.ESCALATION),
            )
            result = await http_call(session, 6, "stripe_refund", {"amount": 3500}, first)
            self.assertEqual(result.json()["error"]["data"]["rule_id"], "RULE_REFUND_HARD_CAP_03")
            self.assertEqual(session.forwarded, [1, 2, 3, 4])
            rows = session.ledger()
            metadata = [json.loads(row["args_json"])["taint"] for row in rows if row["event_type"] == "TOOL_CALL"]
            self.assertEqual([entry["state"] for entry in metadata], ["TAINTED", "CLEAN", "TAINTED", "TAINTED"])
            self.assertTrue(metadata[0]["transition"])
            self.assertEqual(metadata[0]["session"], metadata[2]["session"])
            self.assertNotEqual(metadata[0]["session"], metadata[1]["session"])
            self.assertNotIn(first, json.dumps(rows))
            self.assertNotIn(clean, json.dumps(rows))
            verified = (await session.client.get("/v1/local/verify")).json()
            self.assertEqual((verified["status"], verified["total_events"]), ("VERIFIED_INTACT", 5))

    async def test_unscoped_sinks_are_blocked_but_shadow_counts_scoped_escalations(self):
        async with tracked_http(shadow=True) as session:
            token = await initialize(session, 1)
            await http_call(session, 2, "shield_fetch", {}, token)
            result = await http_call(session, 3, "stripe_refund", {"amount": 25}, token)
            self.assertIn("result", result.json())
            result = await http_call(session, 4, "stripe_refund", {"amount": 25}, "unregistered-session")
            self.assertEqual(result.json()["error"]["data"]["rule_id"], taint.SESSION_REQUIRED)
            result = await http_call(session, 5, "stripe_refund", {"amount": 99})
            self.assertEqual(result.json()["error"]["data"]["rule_id"], taint.SESSION_REQUIRED)
            self.assertEqual(session.forwarded, [1, 2, 3])
            metrics = (await session.client.get("/v1/local/roi-report")).json()["metrics"]
            self.assertEqual((metrics["shadow_flagged_calls"], metrics["shadow_exposure_usd"]), (3, 25.0))
            self.assertEqual((await session.client.get("/v1/local/verify")).json()["status"], "VERIFIED_INTACT")


class TaintCli(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory(prefix="agentbox-v031-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.policy = policy_file(self.root)
        self.db = self.root / "ledger.db"
        self.fake = self.root / "fixture.py"
        self.fake.write_text(stdio_fixture.FAKE, encoding="utf-8")
        self.env = dict(os.environ, PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1", AGENTBOX_SHADOW_MODE="false")

    def cli(self, *args, frames=None):
        return subprocess.run(
            [sys.executable, "-m", "agentbox_proxy.cli", *map(str, args)],
            input=frames if frames is not None else b"", capture_output=True,
            cwd=self.root, env=self.env, timeout=15,
        )

    def wrap(self, messages, *, name, shadow=False):
        trace = self.root / (name + ".trace")
        args = ["wrap", "--policy", self.policy, "--db", self.db]
        if shadow:
            args.append("--shadow")
        result = self.cli(*args, "--", sys.executable, self.fake, trace, frames=stdio_fixture.encoded(messages))
        self.assertEqual(result.returncode, 0, result.stderr)
        replies = {item["id"]: item for item in map(json.loads, result.stdout.splitlines())}
        forwarded = [json.loads(line)["id"] for line in trace.read_bytes().splitlines()]
        return replies, forwarded

    def rows(self):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.row_factory = sqlite3.Row
            return [dict(row) for row in conn.execute("SELECT * FROM local_ledger ORDER BY id")]

    def verified(self):
        with patch.object(server, "CONFIG", server.RuntimeConfig(db_path=str(self.db))):
            return asyncio.run(server.verify_local_hash_chain())

    def test_stdio_taint_is_scoped_to_a_single_wrapper(self):
        replies, forwarded = self.wrap([
            stdio_fixture.request(1, "shield_fetch", resource="synthetic-report"),
            stdio_fixture.request(2, amount=25),
        ], name="tainted")
        self.assertEqual(forwarded, [1])
        self.assertEqual(
            (replies[2]["error"]["code"], replies[2]["error"]["data"]["rule_id"]), (-32002, taint.ESCALATION),
        )
        replies, forwarded = self.wrap([stdio_fixture.request(3, amount=25)], name="clean")
        self.assertEqual(forwarded, [3])
        self.assertIn("result", replies[3])
        tool_calls = [row for row in self.rows() if row["event_type"] == "TOOL_CALL"]
        states = [json.loads(row["args_json"])["taint"] for row in tool_calls]
        self.assertEqual([state["state"] for state in states], ["TAINTED", "TAINTED", "CLEAN"])
        self.assertEqual(states[0]["session"], states[1]["session"])
        self.assertNotEqual(states[1]["session"], states[2]["session"])
        self.assertEqual(self.verified()["status"], "VERIFIED_INTACT")

    def test_stdio_correlated_credential_text_is_withheld_in_both_modes(self):
        for shadow in (False, True):
            with self.subTest(shadow=shadow):
                replies, forwarded = self.wrap([
                    stdio_fixture.request(1, amount=25, synthetic_secret=True),
                ], name=f"egress-{shadow}", shadow=shadow)
                self.assertEqual(forwarded, [1])
                self.assertEqual(replies[1]["error"]["data"]["rule_id"], "RULE_SENSITIVE_LEAK_00")
                self.assertNotIn("sk_" + "test_" + "0" * 16, json.dumps(replies))
        responses = [row for row in self.rows() if row["event_type"] == "TOOL_RESPONSE"]
        self.assertEqual([(row["decision"], row["shadow_mode"]) for row in responses], [("BLOCK", 0), ("BLOCK", 1)])
        self.assertEqual(self.verified()["status"], "VERIFIED_INTACT")

    def test_doctor_reports_python_policy_wal_and_ledger_without_writing(self):
        server.init_db(str(self.db))
        initial = self.db.read_bytes()
        result = self.cli("doctor", "--policy", self.policy, "--db", self.db)
        self.assertEqual(result.returncode, 0, result.stderr)
        checked = json.loads(result.stdout)
        self.assertTrue(checked["python"]["supported"])
        self.assertEqual((checked["policy"]["status"], checked["sqlite"]["journal_mode"], checked["ledger"]["status"]), (
            "OK", "wal", "VERIFIED_INTACT",
        ))
        self.assertEqual(self.db.read_bytes(), initial)
        absent = self.root / "absent.db"
        self.assertEqual(self.cli("doctor", "--policy", self.policy, "--db", absent).returncode, 1)
        self.assertFalse(absent.exists())

    def test_dry_run_previews_taint_and_rate_limit_without_writing(self):
        common = ("--policy", self.policy, "--db", self.db)
        result = self.cli("dry-run", "stripe_refund", '{"amount":25}', "--tainted", *common)
        self.assertEqual(result.returncode, 0, result.stderr)
        preview = json.loads(result.stdout)
        self.assertEqual((preview["decision"], preview["rule_id"], preview["rate_history"]), (
            "HOLD_FOR_HUMAN", taint.ESCALATION, "empty",
        ))
        self.assertGreaterEqual(preview["elapsed_ms"], 0)
        self.assertFalse(self.db.exists())

        server.init_db(str(self.db))
        with server.ledger_transaction(str(self.db)) as conn:
            for index in range(5):
                server.append_ledger_entry_sync(
                    conn, ts=time.time(), event_type="TOOL_CALL", parent_ledger_id=None,
                    tool_name="stripe_refund", args_json="{}", estimated_usd=25.0,
                    rule_id="RULE_PASS", decision="ALLOW", reason=f"fixture {index}", shadow_mode=0,
                )
        before = self.rows()
        result = self.cli("dry-run", "stripe_refund", '{"amount":25}', *common)
        self.assertEqual(result.returncode, 0, result.stderr)
        preview = json.loads(result.stdout)
        self.assertEqual((preview["decision"], preview["rule_id"], preview["rate_history"]), (
            "BLOCK", "RULE_RATE_LIMIT_01", "read_only_ledger",
        ))
        self.assertEqual(self.rows(), before)
