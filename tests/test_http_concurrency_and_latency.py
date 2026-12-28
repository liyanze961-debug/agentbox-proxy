"""Run with python -m unittest discover -s tests -p test_http_concurrency_and_latency.py -v."""

import asyncio
import json
import math
import os
import re
import signal
import socket
import sqlite3
import statistics
import subprocess
import sys
import time
import unittest
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx


HOST = "127.0.0.1"
REPO = Path(__file__).resolve().parents[1]
POLICY = REPO / "src/agentbox_proxy/default_policy.yaml"
REFUND_CAP = "RULE_REFUND_HARD_CAP_03"
RATE_LIMIT = "RULE_RATE_LIMIT_01"


def free_port():
    with socket.socket() as candidate:
        candidate.bind((HOST, 0))
        return candidate.getsockname()[1]


def cli_env():
    excluded = {
        "http_proxy", "https_proxy", "all_proxy", "no_proxy",
        "agentbox_shadow_mode", "feishu_webhook_url", "web_concurrency",
    }
    env = {name: value for name, value in os.environ.items() if name.lower() not in excluded}
    return dict(
        env, PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1", PYTHONUNBUFFERED="1",
        AGENTBOX_SHADOW_MODE="false", FEISHU_WEBHOOK_URL="", NO_PROXY=HOST,
    )


def wait_ready(process, base_url, log):
    deadline = time.monotonic() + 15
    with httpx.Client(timeout=0.5, trust_env=False) as client:
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(f"Uvicorn exited during startup: {process.returncode}")
            if "Uvicorn running on" in log.read_text(encoding="utf-8", errors="replace"):
                try:
                    response = client.get(base_url + "/openapi.json")
                    if response.status_code == 200:
                        return
                except httpx.TransportError:
                    pass
            time.sleep(0.05)
    raise TimeoutError(f"Uvicorn did not become ready at {base_url}")


def stop(process, port):
    if process.poll() is None:
        if os.name == "nt":
            # The venv executable is a Windows redirector with a separate Python child.
            killed = subprocess.run(
                ["taskkill.exe", "/PID", str(process.pid), "/T", "/F"],
                capture_output=True, encoding="mbcs", errors="replace", timeout=10,
            )
            if killed.returncode and process.poll() is None:
                print(killed.stdout + killed.stderr, flush=True)
                process.terminate()
        else:
            process.send_signal(signal.SIGINT)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        with socket.socket() as probe:
            probe.settimeout(0.5)
            if probe.connect_ex((HOST, port)) != 0:
                return
        time.sleep(0.05)
    raise RuntimeError(f"Port {port} is still listening after child teardown")


@contextmanager
def running_cli(directory, name, command, args, cleanup):
    port = free_port()
    base_url = f"http://{HOST}:{port}"
    log = directory / f"{name}.log"
    argv = [sys.executable, "-m", "agentbox_proxy.cli", command, "--host", HOST, "--port", str(port), *args]
    with log.open("wb") as stream:
        process = subprocess.Popen(argv, cwd=REPO, env=cli_env(), stdout=stream, stderr=subprocess.STDOUT)
    try:
        wait_ready(process, base_url, log)
        yield base_url, log
    except BaseException:
        print(f"--- {name} child output ---", flush=True)
        print(log.read_text(encoding="utf-8", errors="replace"), flush=True)
        raise
    finally:
        stop(process, port)
        cleanup.append({"name": name, "pid": process.pid, "port": port, "exit": process.returncode})


def proxy(directory, name, downstream, cleanup):
    database = directory / f"{name}.db"
    return database, running_cli(directory, name, "run", [
        "--downstream", downstream + "/mcp", "--db", str(database), "--policy", str(POLICY),
    ], cleanup)


def call_body(request_id, tool, args):
    return {
        "jsonrpc": "2.0", "id": request_id, "method": "tools/call",
        "params": {"name": tool, "arguments": args},
    }


def outcome(response, request_id):
    if response.status_code != 200:
        return {"id": request_id, "kind": "ERROR", "http_status": response.status_code, "body": response.text}
    try:
        body = response.json()
        assert body["id"] == request_id and body["jsonrpc"] == "2.0"
        if "error" in body:
            error = body["error"]
            if error["code"] == -32001:
                return {
                    "id": request_id, "kind": "BLOCK", "rule": error["data"]["rule_id"],
                    "ledger_id": error["data"]["ledger_id"], "message": error["message"],
                }
        elif body["result"]["content"][0]["text"].startswith("[EXECUTED]"):
            return {"id": request_id, "kind": "ALLOW"}
    except (ValueError, KeyError, TypeError, IndexError, AssertionError):
        pass
    return {"id": request_id, "kind": "ERROR", "http_status": response.status_code, "body": response.text}


def distribution(samples):
    ordered = sorted(samples)
    return {
        "min": round(ordered[0], 3),
        "p50": round(statistics.median(ordered), 3),
        "p95": round(ordered[math.ceil(len(ordered) * 0.95) - 1], 3),
        "p99": round(ordered[math.ceil(len(ordered) * 0.99) - 1], 3),
        "max": round(ordered[-1], 3),
    }


def check_child_output(log):
    output = log.read_text(encoding="utf-8", errors="replace")
    if any(marker in output.lower() for marker in (
        "database is locked", "database table is locked", "500 internal server error",
        "exception in asgi application",
    )):
        raise AssertionError(f"Uncaught server error in {log.name}:\n{output}")


async def concurrent_calls(base_url):
    limits = httpx.Limits(max_connections=10, max_keepalive_connections=10)
    async with httpx.AsyncClient(base_url=base_url, timeout=15, limits=limits, trust_env=False) as client:
        async def issue(request_id):
            try:
                response = await client.post("/mcp", json=call_body(
                    request_id, "stripe_refund", {"order_id": f"mock-{request_id}", "amount": 25},
                ))
                return outcome(response, request_id)
            except httpx.HTTPError as exc:
                return {"id": request_id, "kind": "ERROR", "detail": str(exc)}

        return await asyncio.gather(*(issue(request_id) for request_id in range(1, 11)))


class RealHttpRegression(unittest.TestCase):
    def latency(self, directory, downstream, cleanup):
        samples = []
        warmups = 0
        # Six fresh default-policy ledgers keep each refund batch within its five-call budget.
        for batch in range(6):
            _, process = proxy(directory, f"latency-{batch + 1}", downstream, cleanup)
            with process as (base_url, log), httpx.Client(base_url=base_url, timeout=15, trust_env=False) as client:
                if batch == 0:
                    for request_id in range(1, 6):
                        response = client.post("/mcp", json=call_body(
                            request_id, "send_bulk_email", {"recipient_count": 1},
                        ))
                        result = outcome(response, request_id)
                        self.assertEqual(result["kind"], "ALLOW", result)
                        warmups += 1
                for offset in range(5):
                    request_id = 6 + batch * 5 + offset
                    body = call_body(request_id, "stripe_refund", {"order_id": f"mock-{request_id}", "amount": 2100})
                    start = time.perf_counter_ns()
                    response = client.post("/mcp", json=body)
                    elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
                    result = outcome(response, request_id)
                    self.assertEqual((result["kind"], result.get("rule")), ("BLOCK", REFUND_CAP), result)
                    internal = re.match(r"^\[AgentBox BLOCKED in ([0-9.]+)ms\]", result["message"])
                    self.assertIsNotNone(internal, result)
                    samples.append({
                        "id": request_id, "batch": batch + 1, "rule": result["rule"],
                        "http_ms": elapsed_ms, "proxy_recorded_ms": float(internal.group(1)),
                    })
                check_child_output(log)
        self.assertEqual((warmups, len(samples)), (5, 30))
        http = [sample["http_ms"] for sample in samples]
        internal = [sample["proxy_recorded_ms"] for sample in samples]
        print("EVIDENCE " + json.dumps({
            "case": "enforced_http_hard_block", "warmups": warmups, "samples": samples,
            "http_ms": distribution(http), "proxy_recorded_ms": distribution(internal),
            "http_at_or_above_10_ms": sum(value >= 10 for value in http),
            "proxy_at_or_above_10_ms": sum(value >= 10 for value in internal),
        }), flush=True)

    def concurrency(self, directory, downstream, cleanup):
        database, process = proxy(directory, "concurrent", downstream, cleanup)
        with process as (base_url, log):
            results = asyncio.run(concurrent_calls(base_url))
            with httpx.Client(base_url=base_url, timeout=10, trust_env=False) as client:
                verification = client.get("/v1/local/verify")
            with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as conn:
                rows = conn.execute(
                    "SELECT id, event_type, tool_name, rule_id, decision FROM local_ledger ORDER BY id"
                ).fetchall()
                quick_check = conn.execute("PRAGMA quick_check").fetchone()[0]
            counts = {kind: sum(row["kind"] == kind for row in results) for kind in ("ALLOW", "BLOCK", "ERROR")}
            print("EVIDENCE " + json.dumps({
                "case": "concurrent_rate_limit", "requests": results, "counts": counts,
                "verify_http_status": verification.status_code, "verify_raw": verification.text,
                "sqlite_rows": rows, "sqlite_quick_check": quick_check,
            }), flush=True)
            self.assertEqual(counts, {"ALLOW": 5, "BLOCK": 5, "ERROR": 0}, results)
            blocked = [row for row in results if row["kind"] == "BLOCK"]
            self.assertTrue(all(row["rule"] == RATE_LIMIT for row in blocked), blocked)
            self.assertEqual(len(rows), 10)
            self.assertTrue(all(row[1:3] == ("TOOL_CALL", "stripe_refund") for row in rows), rows)
            self.assertEqual({row["ledger_id"] for row in blocked}, {row[0] for row in rows if row[3:] == (RATE_LIMIT, "BLOCK")})
            self.assertEqual(sum(row[-1] == "ALLOW" for row in rows), 5)
            self.assertEqual(quick_check, "ok")
            self.assertEqual(verification.status_code, 200, verification.text)
            verified = verification.json()
            self.assertEqual((verified["status"], verified["total_events"], verified["tool_call_events"],
                              verified["human_decision_events"]), ("VERIFIED_INTACT", len(rows), len(rows), 0))
            check_child_output(log)

    def test_real_loopback_latency_and_concurrent_rate_limit(self):
        cleanup = []
        directory = None
        try:
            with TemporaryDirectory(prefix="agentbox-http-") as temporary:
                directory = Path(temporary).resolve()
                with running_cli(directory, "sandbox", "sandbox", [], cleanup) as (downstream, sandbox_log):
                    self.latency(directory, downstream, cleanup)
                    self.concurrency(directory, downstream, cleanup)
                    check_child_output(sandbox_log)
        finally:
            print("EVIDENCE " + json.dumps({
                "case": "cleanup", "children_stopped_and_ports_closed": cleanup,
                "temporary_directory_removed": directory is not None and not directory.exists(),
            }), flush=True)
        self.assertEqual(len(cleanup), 8)
        self.assertFalse(directory.exists())
