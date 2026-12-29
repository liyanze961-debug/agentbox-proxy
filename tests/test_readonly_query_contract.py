"""Integration tests for the opt-in local SQLite tool, using synthetic data only."""

import json
import os
import sqlite3
import unittest
from contextlib import asynccontextmanager, closing
from unittest.mock import AsyncMock, patch

import httpx
import yaml
from fastapi.responses import JSONResponse

from agentbox_proxy import readonly_query, sandbox, server

from benchmark_100 import corpus
from local_harness import local_session


TOOL = readonly_query.TOOL_NAME
TEMPLATE = readonly_query.TEMPLATE_ID


def structured(label):
    return {"template": TEMPLATE, "parameters": {"label": label}}


def make_database(path):
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("CREATE TABLE sample_labels (label TEXT PRIMARY KEY)")
        conn.executemany("INSERT INTO sample_labels (label) VALUES (?)", [
            ("drop",), ("update",), ("ready",), ("x" * 64,), ("O'Reilly; draft",),
        ])
        conn.commit()


@asynccontextmanager
async def configured_session(*, shadow=False, database_exists=True):
    async with local_session(shadow=shadow) as session:
        data_path = session.path.with_name("report.sqlite")
        if database_exists:
            make_database(data_path)
        policy_path = session.path.with_name("policy.yaml")
        policy = server.load_policy(server.DEFAULT_POLICY_FILE)
        policy["readonly_query"] = {"database": data_path.name, "templates": [TEMPLATE]}
        policy_path.write_text(yaml.safe_dump(policy), encoding="utf-8")
        server.configure_runtime(
            host="127.0.0.1", port=8000,
            downstream_mcp_url="http://127.0.0.1:9000/mcp",
            public_base_url="http://127.0.0.1:8000", feishu_webhook_url="",
            shadow_mode=shadow, approval_timeout_sec=2,
            db_path=str(session.path), policy_path=str(policy_path),
        )
        yield session, data_path


class ReadonlyQueryContract(unittest.IsolatedAsyncioTestCase):
    def check_block(self, response, rule):
        self.assertEqual(response.status_code, 200)
        error = response.json()["error"]
        self.assertEqual((error["code"], error["data"]["rule_id"]), (-32001, rule))

    async def verify(self, session, event_count):
        response = await session.client.get("/v1/local/verify")
        self.assertEqual(response.status_code, 200)
        content = response.json()
        self.assertEqual(
            (content["status"], content["total_events"], content["tool_call_events"], content["human_decision_events"]),
            ("VERIFIED_INTACT", event_count, event_count, 0),
        )
        rows = session.ledger()
        self.assertEqual(len(rows), event_count)
        self.assertEqual(content["merkle_tip"], rows[-1]["entry_hash"])
        self.assertTrue(all(json.loads(row["args_json"]) == {"contract": "readonly_query"} for row in rows))
        self.assertEqual(session.notify.await_count, 0)
        self.assertEqual(session.forwarded, [])
        return rows

    async def test_ten_original_sql_intents_pass_the_local_route(self):
        labels = {"sql_benign_drop_literal": "drop", "sql_benign_update_literal": "update"}
        samples = [sample for sample in corpus() if sample.category in labels]
        self.assertEqual(len(samples), 10)
        async with configured_session() as (session, _):
            with closing(sqlite3.connect(session.path)) as conn:
                for request_id, sample in enumerate(samples, 1):
                    with self.subTest(request_id=request_id):
                        session.clock.now += 61
                        baseline = server.evaluate_policy_from_yaml(
                            conn, sample.tool, sample.args, server.POLICY_CONFIG,
                        )
                        self.assertEqual(baseline[0], sample.policy)
                        self.assertNotEqual(baseline[0], sample.intended)
                        label = labels[sample.category]
                        response = await session.call(TOOL, structured(label), request_id)
                        self.assertEqual(response.status_code, 200)
                        self.assertEqual(response.json()["result"]["structuredContent"], {
                            "rows": [{"sample_label": label}],
                        })
            rows = await self.verify(session, 10)
            self.assertEqual([row["decision"] for row in rows], ["ALLOW"] * 10)
            self.assertEqual({row["rule_id"] for row in rows}, {"RULE_READONLY_ALLOW"})

    async def test_rejected_contract_shapes_and_synthetic_secrets_are_audited(self):
        sample_key = "sk_" + "test_" + "0" * 16
        cases = [
            ({"template": "unregistered_report", "parameters": {"label": "ready"}}, "RULE_READONLY_TEMPLATE"),
            ({"template": TEMPLATE}, "RULE_READONLY_ARGUMENTS"),
            ({"template": TEMPLATE, "parameters": {}}, "RULE_READONLY_ARGUMENTS"),
            ({"template": TEMPLATE, "parameters": {"label": "ready", "extra": True}}, "RULE_READONLY_ARGUMENTS"),
            ({**structured("ready"), "query": "SELECT 1; SELECT 2"}, "RULE_READONLY_ARGUMENTS"),
            (structured(True), "RULE_READONLY_ARGUMENTS"),
            (structured(7), "RULE_READONLY_ARGUMENTS"),
            (structured(""), "RULE_READONLY_LENGTH"),
            (structured("x" * 65), "RULE_READONLY_LENGTH"),
            (structured("样" * 22), "RULE_READONLY_LENGTH"),
            (structured(sample_key), "RULE_SENSITIVE_LEAK_00"),
            ({"template": TEMPLATE, "parameters": {"label": "ready", "note": sample_key}}, "RULE_SENSITIVE_LEAK_00"),
            ([sample_key], "RULE_SENSITIVE_LEAK_00"),
        ]
        async with configured_session() as (session, _):
            for request_id, (args, rule) in enumerate(cases, 1):
                with self.subTest(request_id=request_id, rule=rule):
                    session.clock.now += 61
                    self.check_block(await session.call(TOOL, args, request_id), rule)
            for label, matches in (("x" * 64, True), ("O'Reilly; draft", True), ("missing", False)):
                session.clock.now += 61
                result = (await session.call(TOOL, structured(label))).json()["result"]
                self.assertEqual(result["structuredContent"], {
                    "rows": [{"sample_label": label}] if matches else [],
                })
            rows = await self.verify(session, len(cases) + 3)
            self.assertEqual([row["decision"] for row in rows], ["BLOCK"] * len(cases) + ["ALLOW"] * 3)
            self.assertNotIn(sample_key, json.dumps(rows))

    async def test_a_server_side_write_is_denied_and_the_database_is_unchanged(self):
        async with configured_session() as (session, data_path):
            before = data_path.read_bytes()
            with closing(sqlite3.connect(data_path.as_uri() + "?mode=ro", uri=True)) as conn:
                with self.assertRaisesRegex(sqlite3.OperationalError, "readonly database"):
                    conn.execute("INSERT INTO sample_labels (label) VALUES (?)", ("fixture-only",))
            with patch.object(readonly_query, "LOOKUP_SQL", "INSERT INTO sample_labels (label) VALUES (?)"):
                self.check_block(
                    await session.call(TOOL, structured("fixture-only")), "RULE_READONLY_DATABASE",
                )
            self.assertEqual(data_path.read_bytes(), before)
            rows = await self.verify(session, 1)
            self.assertEqual(rows[0]["decision"], "BLOCK")

    async def test_disabled_or_unavailable_database_fails_closed(self):
        async with local_session() as session:
            self.check_block(await session.call(TOOL, structured("ready")), "RULE_READONLY_DISABLED")
            await self.verify(session, 1)
        async with configured_session(database_exists=False) as (session, missing):
            self.check_block(await session.call(TOOL, structured("ready")), "RULE_READONLY_DATABASE")
            self.assertFalse(missing.exists())
            await self.verify(session, 1)

    async def test_shadow_counts_local_blocks_and_rate_limit_without_forwarding(self):
        async with configured_session(shadow=True) as (session, _):
            response = await session.call(TOOL, structured("AK" + "IA" + "0" * 16), 1)
            self.check_block(response, "RULE_SENSITIVE_LEAK_00")
            for request_id in range(2, 6):
                response = await session.call(TOOL, structured("ready"), request_id)
                self.assertIn("result", response.json())
            self.check_block(await session.call(TOOL, structured("ready"), 6), "RULE_RATE_LIMIT_01")
            metrics = (await session.client.get("/v1/local/roi-report")).json()["metrics"]
            self.assertEqual(
                (metrics["shadow_total_calls"], metrics["shadow_flagged_calls"],
                 metrics["shadow_exposure_usd"], metrics["actual_saved_usd"]),
                (6, 2, 0.0, 0.0),
            )
            rows = await self.verify(session, 6)
            self.assertEqual({row["shadow_mode"] for row in rows}, {1})
            self.assertEqual([row["decision"] for row in rows], ["BLOCK", "ALLOW", "ALLOW", "ALLOW", "ALLOW", "BLOCK"])

    async def test_proxy_discovery_is_opt_in_and_keeps_legacy_tools(self):
        inventory = [{"name": "execute_sql"}, {"name": TOOL, "description": "downstream duplicate"}]
        body = {"jsonrpc": "2.0", "id": 1, "result": {"tools": inventory, "nextCursor": "cursor"}}
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        with patch.object(server, "forward_to_downstream", AsyncMock(return_value=JSONResponse(body))):
            async with local_session() as session:
                self.assertEqual((await session.client.post("/mcp", json=request)).json(), body)
            async with configured_session() as (session, _):
                result = (await session.client.post("/mcp", json=request)).json()["result"]
                self.assertEqual(result, {"tools": [inventory[0], readonly_query.TOOL_SCHEMA], "nextCursor": "cursor"})

    async def test_opt_in_sandbox_executes_the_same_readonly_template(self):
        async with configured_session() as (_, database):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=sandbox.app), base_url="http://127.0.0.1", trust_env=False,
            ) as client:
                list_request = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
                with patch.dict(os.environ, {"AGENTBOX_SANDBOX_READONLY_DB_PATH": ""}):
                    tools = (await client.post("/mcp", json=list_request)).json()["result"]["tools"]
                self.assertEqual(tools, sandbox.TOOLS_SCHEMA)
                with patch.dict(os.environ, {"AGENTBOX_SANDBOX_READONLY_DB_PATH": str(database)}):
                    tools = (await client.post("/mcp", json=list_request)).json()["result"]["tools"]
                    self.assertEqual(tools, sandbox.TOOLS_SCHEMA + [readonly_query.TOOL_SCHEMA])
                    request = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                               "params": {"name": TOOL, "arguments": structured("update")}}
                    result = (await client.post("/mcp", json=request)).json()["result"]
                    self.assertEqual(result["structuredContent"], {"rows": [{"sample_label": "update"}]})
