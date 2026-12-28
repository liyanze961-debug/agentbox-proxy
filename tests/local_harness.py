"""In-process AgentBox fixtures with no sockets and no real destinations."""

import asyncio
import json
import sqlite3
from contextlib import ExitStack, asynccontextmanager, closing
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter as real_perf_counter
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx

from agentbox_proxy import server


class Clock:
    """Advance only policy time. HTTP elapsed time still uses a real timer."""

    now = 1_700_000_000.0

    def time(self):
        return self.now

    perf_counter = staticmethod(real_perf_counter)


class LocalSession:
    def __init__(self, client, path, clock, approvals, forwarded, notify):
        self.client = client
        self.path = path
        self.clock = clock
        self.approvals = approvals
        self.forwarded = forwarded
        self.notify = notify

    async def call(self, tool, args, request_id=1):
        return await self.client.post("/mcp", json={
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": tool, "arguments": args},
        })

    async def decide(self, approval, action, *, as_json=False):
        fields = {"token": approval["token"], "action": action}
        body = {"json": fields} if as_json else {"data": fields}
        return await self.client.post(f"/v1/approvals/{approval['approval_id']}/decide", **body)

    def ledger(self):
        with closing(sqlite3.connect(self.path)) as conn:
            conn.row_factory = sqlite3.Row
            return [dict(row) for row in conn.execute("SELECT * FROM local_ledger ORDER BY id")]


@asynccontextmanager
async def local_session(*, shadow=False, approval_timeout=2):
    clock = Clock()
    approvals = asyncio.Queue()
    forwarded = []

    async def capture_approval(**approval):
        approvals.put_nowait(approval)

    def mock_downstream(request):
        assert request.method == "POST" and str(request.url) == "http://127.0.0.1:9000/mcp"
        body = json.loads(request.content)
        forwarded.append(body["id"])
        return httpx.Response(200, json={
            "jsonrpc": "2.0", "id": body["id"], "result": {"mock": "forwarded"},
        })

    def mock_client(**options):
        return httpx.AsyncClient(
            transport=httpx.MockTransport(mock_downstream), trust_env=False, **options,
        )

    with TemporaryDirectory(prefix="agentbox-regression-") as directory, ExitStack() as patches:
        path = Path(directory) / "test.db"
        notify = AsyncMock(side_effect=capture_approval)
        overrides = {
            "CONFIG": server.RuntimeConfig(),
            "POLICY_CONFIG": {},
            "_INITIALIZED": False,
            "PENDING_APPROVALS": {},
            "db_lock": asyncio.Lock(),
            "time": clock,
            "httpx": SimpleNamespace(AsyncClient=mock_client, HTTPError=httpx.HTTPError),
            "notify_local_human_approval": notify,
            "emit_zero_plaintext_witness": lambda **kwargs: None,
        }
        for name, value in overrides.items():
            patches.enter_context(patch.object(server, name, value))
        server.configure_runtime(
            host="127.0.0.1", port=8000,
            downstream_mcp_url="http://127.0.0.1:9000/mcp",
            public_base_url="http://127.0.0.1:8000", feishu_webhook_url="",
            shadow_mode=shadow, approval_timeout_sec=approval_timeout,
            db_path=str(path), policy_path=str(server.DEFAULT_POLICY_FILE),
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=server.app),
            base_url="http://127.0.0.1:8000", trust_env=False,
        ) as client:
            yield LocalSession(client, path, clock, approvals, forwarded, notify)
