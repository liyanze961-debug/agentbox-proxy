"""End-to-end stdio tests against a harmless local subprocess."""

import asyncio
import json
import os
import sqlite3
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from agentbox_proxy import server


FAKE = """import json
from pathlib import Path
import sys

trace = Path(sys.argv[1])
print("fixture on stderr", file=sys.stderr, flush=True)
for raw in sys.stdin.buffer:
    with trace.open("ab") as stream:
        stream.write(raw)
    message = json.loads(raw)
    if "id" not in message:
        continue
    if message.get("method") == "tools/call":
        params = message["params"]
        if params["name"] == "fixture_exit":
            sys.exit(23)
        text = "fixture executed"
        if params["arguments"].get("synthetic_secret"):
            text = "sk_" + "test_" + "0" * 16
        result = {"content": [{"type": "text", "text": text}]}
    elif message.get("method") == "initialize":
        result = {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "fixture", "version": "1"}}
    else:
        result = {"tools": []}
    response = {"jsonrpc": "2.0", "id": message["id"], "result": result}
    sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\\n")
    sys.stdout.flush()
"""


def request(rpc_id, tool="stripe_refund", **args):
    return {"jsonrpc": "2.0", "id": rpc_id, "method": "tools/call", "params": {
        "name": tool, "arguments": args,
    }}


def encoded(messages):
    return b"".join(json.dumps(message).encode("utf-8") + b"\n" for message in messages)


class StdioWrap(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(prefix="agentbox-stdio-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = self.root / "ledger.db"
        self.fake = self.root / "fixture.py"
        self.fake.write_text(FAKE, encoding="utf-8")
        self.env = dict(os.environ, PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1", AGENTBOX_SHADOW_MODE="false")

    def launch(self, *, shadow=False, trace="trace.jsonl", executable=True):
        args = [
            sys.executable, "-m", "agentbox_proxy.cli", "wrap",
            "--db", str(self.db), "--policy", str(server.DEFAULT_POLICY_FILE),
        ]
        if shadow:
            args.append("--shadow")
        child = [sys.executable, str(self.fake), str(self.root / trace)] if executable else [str(self.root / "missing")]
        return subprocess.Popen(
            [*args, "--", *child], cwd=self.root, env=self.env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

    def abort(self, process):
        if process.poll() is None:
            if os.name == "nt":
                subprocess.run(["taskkill.exe", "/PID", str(process.pid), "/T", "/F"], capture_output=True)
            if process.poll() is None:
                process.kill()
        process.wait(timeout=5)

    def exchange(self, messages, **options):
        with self.launch(**options) as process:
            try:
                output, errors = process.communicate(
                    messages if isinstance(messages, bytes) else encoded(messages), timeout=15,
                )
            except BaseException:
                self.abort(process)
                raise
            return process.returncode, output, errors

    def received(self, trace="trace.jsonl"):
        return [json.loads(line) for line in (self.root / trace).read_bytes().splitlines()]

    def book(self):
        with closing(sqlite3.connect(self.db, timeout=5)) as conn:
            self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone(), ("wal",))
            conn.row_factory = sqlite3.Row
            rows = [dict(row) for row in conn.execute("SELECT * FROM local_ledger ORDER BY id")]
        with patch.object(server, "CONFIG", server.RuntimeConfig(db_path=str(self.db))):
            verified = asyncio.run(server.verify_local_hash_chain())
            metrics = asyncio.run(server.generate_local_roi_report(brand="stdio fixture"))["metrics"]
        self.assertEqual(verified["status"], "VERIFIED_INTACT")
        self.assertEqual(verified["total_events"], len(rows))
        return rows, verified, metrics

    def test_transparent_initialize_notification_and_low_risk_call(self):
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            request("read", "execute_sql", query="SELECT 1"),
            request(2, amount=10),
        ]
        raw = encoded(messages)
        code, output, stderr = self.exchange(raw)
        self.assertEqual(code, 0, stderr)
        self.assertIn(b"fixture on stderr", stderr)
        self.assertNotIn(b"fixture on stderr", output)
        self.assertEqual((self.root / "trace.jsonl").read_bytes(), raw)
        responses = [json.loads(line) for line in output.splitlines()]
        self.assertEqual([item["id"] for item in responses], [1, "read", 2])
        self.assertTrue(all("result" in item for item in responses))
        _, verified, _ = self.book()
        self.assertEqual((verified["tool_call_events"], verified["tool_response_events"]), (2, 2))

    def test_enforced_block_hold_and_rate_limit_do_not_reach_child(self):
        messages = [
            request(1, amount=3500), request(2, amount=650),
            *(request(n, amount=10) for n in range(3, 7)),
        ]
        code, output, stderr = self.exchange(messages)
        self.assertEqual(code, 0, stderr)
        responses = {item["id"]: item for item in map(json.loads, output.splitlines())}
        self.assertEqual(responses[1]["error"]["data"]["rule_id"], "RULE_REFUND_HARD_CAP_03")
        self.assertEqual(responses[2]["error"]["code"], -32002)
        self.assertEqual(responses[6]["error"]["data"]["rule_id"], "RULE_RATE_LIMIT_01")
        self.assertEqual([item["id"] for item in self.received()], [3, 4, 5])
        _, verified, metrics = self.book()
        self.assertEqual((verified["tool_call_events"], verified["tool_response_events"]), (6, 3))
        self.assertEqual((metrics["enforced_auto_blocked"], metrics["actual_saved_usd"]), (2, 3510.0))

    def test_shadow_reports_request_exposure_and_withholds_sensitive_egress(self):
        code, output, stderr = self.exchange([
            request(1, amount=3500), request(2, amount=10, synthetic_secret=True),
        ], shadow=True)
        self.assertEqual(code, 0, stderr)
        sentinel = "sk_" + "test_" + "0" * 16
        self.assertNotIn(sentinel.encode(), output)
        responses = {item["id"]: item for item in map(json.loads, output.splitlines())}
        self.assertIn("result", responses[1])
        self.assertEqual(responses[2]["error"]["data"]["rule_id"], "RULE_SENSITIVE_LEAK_00")
        self.assertEqual([item["id"] for item in self.received()], [1, 2])
        rows, verified, metrics = self.book()
        self.assertNotIn(sentinel, json.dumps(rows))
        self.assertEqual((verified["tool_call_events"], verified["tool_response_events"]), (2, 2))
        self.assertEqual(
            (metrics["shadow_flagged_calls"], metrics["shadow_exposure_usd"], metrics["actual_saved_usd"]),
            (1, 3500.0, 0.0),
        )

    def test_launch_failure_is_a_json_rpc_error(self):
        code, output, _ = self.exchange([request(1, amount=10)], executable=False)
        self.assertEqual(code, 1)
        response = json.loads(output)
        self.assertIsNone(response["id"])
        self.assertEqual(response["error"]["code"], -32003)

    def test_unexpected_exit_resolves_in_flight_request_with_client_still_open(self):
        with self.launch() as process:
            try:
                process.stdin.write(encoded([request(7, "fixture_exit")]))
                process.stdin.flush()
                self.assertEqual(process.wait(timeout=10), 1)
                response = json.loads(process.stdout.read())
            finally:
                self.abort(process)
        self.assertEqual((response["id"], response["error"]["code"]), (7, -32003))
        _, verified, _ = self.book()
        self.assertEqual((verified["tool_call_events"], verified["tool_response_events"]), (1, 1))

    def test_two_wrappers_share_the_wal_chain_and_rate_budget(self):
        server.init_db(str(self.db))
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(
                    self.exchange, [request(i, amount=10) for i in range(offset, offset + 5)],
                    trace=f"trace-{offset}.jsonl",
                )
                for offset in (0, 5)
            ]
            combined = []
            for future in futures:
                code, output, stderr = future.result()
                self.assertEqual(code, 0, stderr)
                combined.extend(map(json.loads, output.splitlines()))
        self.assertEqual(len(combined), 10)
        blocked = [item["error"]["data"]["rule_id"] for item in combined if "error" in item]
        self.assertEqual(blocked, ["RULE_RATE_LIMIT_01"] * 5)
        _, verified, _ = self.book()
        self.assertEqual((verified["tool_call_events"], verified["tool_response_events"]), (10, 5))
