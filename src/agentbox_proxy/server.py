import asyncio
import hashlib
import html
import json
import os
import re
import secrets
import sqlite3
import time
import uuid
from contextlib import asynccontextmanager, closing, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs

import httpx
import yaml
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse

from agentbox_proxy import readonly_query, taint

PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_POLICY_FILE = PACKAGE_DIR / "default_policy.yaml"
GENESIS_HASH = "0" * 64

HOP_BY_HOP_HEADERS = {
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "upgrade",
}


@dataclass
class RuntimeConfig:
    downstream_mcp_url: str = "http://127.0.0.1:9000/mcp"
    public_base_url: str = "http://127.0.0.1:8000"
    feishu_webhook_url: str = ""
    shadow_mode: bool = False
    approval_timeout_sec: int = 60
    db_path: str = "agentbox_local.db"
    policy_path: str = str(DEFAULT_POLICY_FILE)
    host: str = "0.0.0.0"
    port: int = 8000
    readonly_settings: Optional[readonly_query.Settings] = None
    taint_policy: taint.Policy = field(default_factory=taint.Policy)
    http_sessions: taint.HttpSessions = field(default_factory=taint.HttpSessions)


CONFIG = RuntimeConfig()
POLICY_CONFIG: Dict[str, Any] = {}
_INITIALIZED = False

db_lock = asyncio.Lock()

# 内存中挂起的人工审批通道（附带一次性随机防伪 token）
PENDING_APPROVALS: Dict[str, Dict[str, Any]] = {}


def resolve_policy_path(explicit_policy: Optional[str] = None) -> Path:
    """策略路径解析顺序：CLI --policy > 环境变量 AGENTBOX_POLICY_PATH > 当前目录 ./policy.yaml > 包内 default_policy.yaml"""
    if explicit_policy:
        return Path(explicit_policy).expanduser().resolve()

    env_policy = os.getenv("AGENTBOX_POLICY_PATH")
    if env_policy:
        return Path(env_policy).expanduser().resolve()

    cwd_policy = Path.cwd() / "policy.yaml"
    if cwd_policy.exists():
        return cwd_policy.resolve()

    return DEFAULT_POLICY_FILE


def load_policy(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"Policy file not found: {path}")
    with path.open("r", encoding="utf-8") as f:
        policy = yaml.safe_load(f)
    if policy is None:
        return {}
    if not isinstance(policy, dict):
        raise ValueError("Policy must contain a YAML mapping")
    return policy


def resolve_ledger_path(db_path: Optional[str] = None) -> Path:
    value = db_path if db_path is not None else os.getenv("AGENTBOX_DB_PATH", "agentbox_local.db")
    return Path(value).expanduser().resolve()


def init_db(db_path: str) -> None:
    target = Path(db_path)
    if target.parent and not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(str(target), timeout=5.0)) as conn:
        conn.execute("PRAGMA busy_timeout=5000")
        if conn.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
            raise sqlite3.OperationalError("Could not enable WAL for the AgentBox ledger")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS local_ledger (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                event_type TEXT NOT NULL,
                parent_ledger_id INTEGER DEFAULT NULL,
                tool_name TEXT NOT NULL,
                args_json TEXT NOT NULL,
                estimated_usd REAL NOT NULL,
                rule_id TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL,
                shadow_mode INTEGER NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            )
        """)
        conn.commit()


@contextmanager
def ledger_transaction(db_path: str):
    """Reserve the writer before reading policy counters and the previous hash."""
    with closing(sqlite3.connect(db_path, timeout=5.0)) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        yield conn


def configure_runtime(
    *,
    host: Optional[str] = None,
    port: Optional[int] = None,
    downstream_mcp_url: Optional[str] = None,
    public_base_url: Optional[str] = None,
    feishu_webhook_url: Optional[str] = None,
    shadow_mode: Optional[bool] = None,
    approval_timeout_sec: Optional[int] = None,
    db_path: Optional[str] = None,
    policy_path: Optional[str] = None,
) -> RuntimeConfig:
    """动态配置运行时参数（CLI 参数优先于环境变量），加载策略并初始化 Append-Only 账本。"""
    global POLICY_CONFIG, _INITIALIZED

    resolved_host = host if host is not None else os.getenv("AGENTBOX_HOST", "0.0.0.0")
    resolved_port = port if port is not None else int(os.getenv("AGENTBOX_PORT", "8000"))
    resolved_downstream = (
        downstream_mcp_url
        if downstream_mcp_url is not None
        else os.getenv("DOWNSTREAM_MCP_URL", "http://127.0.0.1:9000/mcp")
    )
    resolved_public = (
        public_base_url
        if public_base_url is not None
        else os.getenv("PUBLIC_BASE_URL", f"http://127.0.0.1:{resolved_port}")
    ).rstrip("/")
    resolved_feishu = (
        feishu_webhook_url
        if feishu_webhook_url is not None
        else os.getenv("FEISHU_WEBHOOK_URL", "")
    )
    resolved_shadow = (
        shadow_mode
        if shadow_mode is not None
        else (os.getenv("AGENTBOX_SHADOW_MODE", "false").lower() == "true")
    )
    resolved_timeout = (
        approval_timeout_sec
        if approval_timeout_sec is not None
        else int(os.getenv("APPROVAL_TIMEOUT_SEC", "60"))
    )
    resolved_policy_file = resolve_policy_path(policy_path)
    policy = load_policy(resolved_policy_file)
    readonly_settings = readonly_query.Settings.from_policy(policy.get("readonly_query"), resolved_policy_file.parent)
    taint_policy = taint.Policy.from_yaml(policy)

    CONFIG.host = resolved_host
    CONFIG.port = resolved_port
    CONFIG.downstream_mcp_url = resolved_downstream
    CONFIG.public_base_url = resolved_public
    CONFIG.feishu_webhook_url = resolved_feishu
    CONFIG.shadow_mode = resolved_shadow
    CONFIG.approval_timeout_sec = resolved_timeout
    CONFIG.db_path = str(resolve_ledger_path(db_path))
    CONFIG.policy_path = str(resolved_policy_file)
    CONFIG.readonly_settings = readonly_settings
    CONFIG.taint_policy = taint_policy
    CONFIG.http_sessions = taint.HttpSessions()

    POLICY_CONFIG = policy
    init_db(CONFIG.db_path)
    _INITIALIZED = True
    return CONFIG


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if not _INITIALIZED:
        configure_runtime()
    yield


app = FastAPI(title="AgentBox Data-Plane Proxy V2.1", lifespan=lifespan)


# ================= 1. 严格 Append-Only 本地哈希链账本 =================
def build_hash_payload(
    ts: float,
    event_type: str,
    parent_ledger_id: Optional[int],
    tool_name: str,
    args_json: str,
    estimated_usd: float,
    rule_id: str,
    decision: str,
    reason: str,
    shadow_mode: int,
) -> Dict[str, Any]:
    """全字段参与哈希计算：数据库任意字段被篡改，验链接口立即报 409。"""
    return {
        "ts": round(float(ts), 6),
        "event_type": str(event_type),
        "parent_ledger_id": None if parent_ledger_id is None else int(parent_ledger_id),
        "tool_name": str(tool_name),
        "args_json": str(args_json),
        "estimated_usd": round(float(estimated_usd), 2),
        "rule_id": str(rule_id),
        "decision": str(decision),
        "reason": str(reason),
        "shadow_mode": int(shadow_mode),
    }


def sha256_chain(prev_hash: str, payload: Dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(f"{prev_hash}|{canonical}".encode("utf-8")).hexdigest()


def append_ledger_entry_sync(
    conn: sqlite3.Connection,
    *,
    ts: float,
    event_type: str,
    parent_ledger_id: Optional[int],
    tool_name: str,
    args_json: str,
    estimated_usd: float,
    rule_id: str,
    decision: str,
    reason: str,
    shadow_mode: int,
) -> Tuple[int, str, str]:
    """唯一写入账本的入口，严格 Append-Only，绝不执行 UPDATE 或 DELETE。"""
    ts_norm = round(float(ts), 6)
    usd_norm = round(float(estimated_usd), 2)
    shadow_norm = int(shadow_mode)

    row = conn.execute("SELECT entry_hash FROM local_ledger ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = row[0] if row else GENESIS_HASH

    payload = build_hash_payload(
        ts=ts_norm,
        event_type=event_type,
        parent_ledger_id=parent_ledger_id,
        tool_name=tool_name,
        args_json=args_json,
        estimated_usd=usd_norm,
        rule_id=rule_id,
        decision=decision,
        reason=reason,
        shadow_mode=shadow_norm,
    )
    entry_hash = sha256_chain(prev_hash, payload)

    cur = conn.execute(
        """
        INSERT INTO local_ledger (
            ts, event_type, parent_ledger_id, tool_name, args_json,
            estimated_usd, rule_id, decision, reason, shadow_mode,
            prev_hash, entry_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ts_norm,
            event_type,
            parent_ledger_id,
            tool_name,
            args_json,
            usd_norm,
            rule_id,
            decision,
            reason,
            shadow_norm,
            prev_hash,
            entry_hash,
        ),
    )
    return int(cur.lastrowid), prev_hash, entry_hash


# ================= 2. 基于 policy.yaml 的确定性风控引擎 =================
def compute_tool_exposure(
    tool_cfg: Dict[str, Any], args: Dict[str, Any], fixed_override: Optional[float] = None
) -> float:
    if fixed_override is not None:
        return round(float(fixed_override), 2)
    exposure_field = tool_cfg.get("exposure_field")
    if not exposure_field:
        return 0.0
    raw_val = args.get(exposure_field)
    try:
        numeric_val = max(0.0, float(raw_val))
    except (TypeError, ValueError):
        return 0.0
    multiplier = float(tool_cfg.get("exposure_multiplier", 1.0))
    return round(numeric_val * multiplier, 2)


def evaluate_sensitive_leak(payload: Any, policy: Dict[str, Any]) -> Optional[Tuple[str, str, str, float]]:
    leak_cfg = policy.get("global_rules", {}).get("sensitive_leak_guard")
    if leak_cfg:
        serialized = json.dumps(payload, ensure_ascii=False)
        for pattern in leak_cfg.get("patterns", []):
            if re.search(pattern, serialized):
                return (
                    str(leak_cfg.get("action", "BLOCK")),
                    str(leak_cfg.get("rule_id", "RULE_SENSITIVE_LEAK_00")),
                    str(leak_cfg.get("reason", "Sensitive credential detected in arguments")),
                    round(float(leak_cfg.get("fixed_exposure_usd", 1000.0)), 2),
                )
    return None


def evaluate_policy_from_yaml(
    conn: Optional[sqlite3.Connection], tool_name: str, args: Dict[str, Any], policy: Dict[str, Any],
    *, now: Optional[float] = None,
) -> Tuple[str, str, str, float]:
    """
    返回: (decision, rule_id, reason, estimated_exposure_usd)
    decision: ALLOW | HOLD_FOR_HUMAN | BLOCK
    """
    global_rules = policy.get("global_rules", {})
    tools_cfg = policy.get("tools", {})
    tool_cfg = tools_cfg.get(tool_name, {})
    base_exposure = compute_tool_exposure(tool_cfg, args)

    # 1) 全局敏感凭证防泄露正则扫描
    leak = evaluate_sensitive_leak(args, policy)
    if leak is not None:
        return leak

    # 2) 滑动窗口频次锁（支持按工具覆写，仅统计 TOOL_CALL 事件）
    rl_cfg = tool_cfg.get("rate_limit") or global_rules.get("rate_limit")
    if rl_cfg:
        window_sec = int(rl_cfg.get("window_seconds", 60))
        max_calls = int(rl_cfg.get("max_calls_per_tool", 5))
        window_start = (time.time() if now is None else now) - window_sec
        recent_cnt = 0
        if conn is not None:
            recent_cnt = conn.execute(
                """
                SELECT COUNT(*) FROM local_ledger
                WHERE event_type = 'TOOL_CALL' AND tool_name = ? AND ts >= ?
                """,
                (tool_name, window_start),
            ).fetchone()[0]
        if recent_cnt >= max_calls:
            return (
                str(rl_cfg.get("action", "BLOCK")),
                str(rl_cfg.get("rule_id", "RULE_RATE_LIMIT_01")),
                f"{rl_cfg.get('reason', 'Rate limit hit')} ({recent_cnt} calls in {window_sec}s)",
                base_exposure,
            )

    if not tool_cfg:
        return "ALLOW", "RULE_UNMANAGED", "Tool has no high-risk policy configured", 0.0

    # 3) 按 policy.yaml 中声明的顺序执行工具级确定性规则
    for rule in tool_cfg.get("rules", []):
        field = rule.get("field")
        op = rule.get("operator")
        rule_id = str(rule.get("rule_id", "RULE_CUSTOM"))
        action = str(rule.get("action", "BLOCK"))
        reason = str(rule.get("reason", f"Triggered rule {rule_id}"))
        fixed_usd = rule.get("fixed_exposure_usd")

        if field not in args:
            continue
        raw_val = args.get(field)

        if op in ("gt", "gte", "lt", "lte", "eq"):
            try:
                num_val = float(raw_val)
                threshold = float(rule["value"])
            except (TypeError, ValueError):
                return (
                    "BLOCK",
                    f"{rule_id}_TYPE_ERR",
                    f"Field '{field}' must be numeric for rule {rule_id}",
                    base_exposure,
                )

            matched = (
                (op == "gt" and num_val > threshold)
                or (op == "gte" and num_val >= threshold)
                or (op == "lt" and num_val < threshold)
                or (op == "lte" and num_val <= threshold)
                or (op == "eq" and num_val == threshold)
            )
            if matched:
                exposure = compute_tool_exposure(tool_cfg, args, fixed_usd)
                return action, rule_id, f"{reason} (got {field}={num_val})", exposure

        elif op == "regex":
            pattern = str(rule.get("pattern", ""))
            flags = re.IGNORECASE if rule.get("ignore_case", True) else 0
            if re.search(pattern, str(raw_val), flags=flags):
                exposure = compute_tool_exposure(tool_cfg, args, fixed_usd)
                return action, rule_id, reason, exposure

    return "ALLOW", "RULE_PASS", "Passed all deterministic policy checks", base_exposure


# ================= 3. 零明文云端公证载荷 + 请求头透传过滤 =================
def emit_zero_plaintext_witness(
    ledger_id: int,
    ts: float,
    event_type: str,
    parent_ledger_id: Optional[int],
    rule_id: str,
    decision: str,
    prev_hash: str,
    entry_hash: str,
) -> Dict[str, Any]:
    """严格控制/公证平面红线：绝不包含 tool 参数、金额、姓名或 Prompt 明文。"""
    witness_receipt = {
        "ledger_id": ledger_id,
        "ts": round(float(ts), 6),
        "event_type": event_type,
        "parent_ledger_id": parent_ledger_id,
        "rule_id": rule_id,
        "decision": decision,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
    }
    print(f"[WITNESS-OUTBOUND (ZERO-PLAINTEXT)] {json.dumps(witness_receipt)}", flush=True)
    return witness_receipt


def extract_forward_headers(request: Request) -> Dict[str, str]:
    """透传原始请求头，严格过滤 hop-by-hop 头及 Connection 字段中声明的头。"""
    connection_tokens = {
        token.strip().lower()
        for token in request.headers.get("connection", "").split(",")
        if token.strip()
    }
    excluded = HOP_BY_HOP_HEADERS | connection_tokens
    return {
        k: v
        for k, v in request.headers.items()
        if k.lower() not in excluded
    }


async def forward_to_downstream(body: Dict[str, Any], headers: Dict[str, str]) -> JSONResponse:
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(CONFIG.downstream_mcp_url, json=body, headers=headers)
        try:
            content = resp.json()
        except ValueError:
            content = {
                "jsonrpc": "2.0",
                "id": body.get("id"),
                "error": {
                    "code": -32603,
                    "message": f"Downstream returned non-JSON response (HTTP {resp.status_code})",
                },
            }
        session_id = resp.headers.get(taint.SESSION_HEADER) if CONFIG.taint_policy.enabled else None
        response_headers = (
            {taint.SESSION_HEADER: session_id}
            if session_id and body.get("method") == "initialize" and resp.status_code == 200
            else None
        )
        return JSONResponse(content=content, status_code=resp.status_code, headers=response_headers)
    except httpx.HTTPError as exc:
        return JSONResponse(
            content={
                "jsonrpc": "2.0",
                "id": body.get("id"),
                "error": {"code": -32603, "message": f"Downstream MCP unreachable: {exc}"},
            },
            status_code=502,
        )


# ================= 4. 本地直连飞书通知 + 防预加载二次确认页 =================
async def notify_local_human_approval(
    approval_id: str,
    token: str,
    tool_name: str,
    args: Dict[str, Any],
    reason: str,
    exposure_usd: float,
) -> None:
    confirm_url = f"{CONFIG.public_base_url}/v1/approvals/{approval_id}?token={token}"
    decide_url = f"{CONFIG.public_base_url}/v1/approvals/{approval_id}/decide"

    print("\n" + "=" * 72)
    print(f"🚨 [HOLD_FOR_HUMAN] 拦截高危操作 | Approval ID: {approval_id}")
    print(f"   工具: {tool_name} | 预估敞口: ${exposure_usd:,.2f}")
    print(f"   参数(仅内网可见): {json.dumps(args, ensure_ascii=False)}")
    print(f"   原因: {reason}")
    print(f"   🌐 浏览器/真机确认页(防预加载): {confirm_url}")
    print(f"   🛑 终端一键驳回: curl -X POST '{decide_url}' -d 'token={token}&action=REJECT'")
    print(f"   ✅ 终端一键放行: curl -X POST '{decide_url}' -d 'token={token}&action=APPROVE'")
    print("=" * 72 + "\n", flush=True)

    if not CONFIG.feishu_webhook_url:
        return

    feishu_card = {
        "msg_type": "interactive",
        "card": {
            "header": {
                "title": {"tag": "plain_text", "content": f"🚨 AgentBox 高危操作拦截：{tool_name}"},
                "template": "red",
            },
            "elements": [
                {
                    "tag": "markdown",
                    "content": (
                        f"**触发原因**：{reason}\n"
                        f"**预估风险敞口**：`${exposure_usd:,.2f}`\n"
                        f"**调用参数（内网直发）**：`{json.dumps(args, ensure_ascii=False)}`\n"
                        f"**审批单号**：`{approval_id}`\n"
                        f"*请在 {CONFIG.approval_timeout_sec} 秒内打开确认页处理，超时自动熔断止损。*"
                    ),
                },
                {
                    "tag": "action",
                    "actions": [
                        {
                            "tag": "button",
                            "text": {"tag": "plain_text", "content": "🔍 前往安全确认页（批准 / 驳回）"},
                            "type": "primary",
                            "url": confirm_url,
                        }
                    ],
                },
            ],
        },
    }
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            await client.post(CONFIG.feishu_webhook_url, json=feishu_card)
    except Exception as exc:
        print(f"[WARN] Feishu webhook send failed: {exc}", flush=True)


@app.get("/v1/approvals/{approval_id}", response_class=HTMLResponse)
async def render_approval_confirmation_page(approval_id: str, token: str = Query(...)):
    """严格只读的 HTML 二次确认页：绝不在 GET 请求中修改任何状态。"""
    record = PENDING_APPROVALS.get(approval_id)
    if not record or not secrets.compare_digest(record["token"], token):
        return HTMLResponse(
            status_code=404,
            content="""
            <!DOCTYPE html>
            <html lang="zh-CN">
            <head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
            <title>审批单已失效 - AgentBox</title></head>
            <body style="font-family:system-ui,sans-serif;max-width:520px;margin:48px auto;padding:20px;">
              <h2>审批单已处理、超时或令牌无效</h2>
              <p style="color:#666;">出于安全策略，每个审批链接仅限一次性有效使用。</p>
            </body></html>
            """,
        )

    remaining = max(0, int(record["expires_at"] - time.time()))
    safe_id = html.escape(approval_id)
    safe_token = html.escape(token)
    safe_tool = html.escape(str(record["tool_name"]))
    safe_reason = html.escape(str(record["reason"]))
    safe_args = html.escape(json.dumps(record["args"], ensure_ascii=False, indent=2))
    safe_usd = f"${record['exposure_usd']:,.2f}"

    return HTMLResponse(
        content=f"""
        <!DOCTYPE html>
        <html lang="zh-CN">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width,initial-scale=1">
          <title>AgentBox 高危操作人工确认</title>
          <style>
            body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#f6f8fa; margin:0; padding:20px; }}
            .card {{ max-width:560px; margin:24px auto; background:#fff; border-radius:12px; padding:24px; box-shadow:0 4px 18px rgba(0,0,0,0.08); }}
            h2 {{ margin-top:0; color:#d93025; }}
            .meta {{ font-size:14px; color:#333; line-height:1.7; }}
            pre {{ background:#111827; color:#f9fafb; padding:12px; border-radius:8px; overflow-x:auto; font-size:13px; }}
            .actions {{ display:flex; gap:12px; margin-top:20px; }}
            form {{ flex:1; margin:0; }}
            button {{ width:100%; padding:14px; border:none; border-radius:8px; font-size:16px; font-weight:600; cursor:pointer; }}
            .reject {{ background:#dc2626; color:#fff; }}
            .approve {{ background:#16a34a; color:#fff; }}
          </style>
        </head>
        <body>
          <div class="card">
            <h2>🚨 高危操作人工审批确认</h2>
            <div class="meta">
              <div><strong>审批单号：</strong><code>{safe_id}</code></div>
              <div><strong>拦截工具：</strong><code>{safe_tool}</code></div>
              <div><strong>预估敞口：</strong><strong>{safe_usd}</strong></div>
              <div><strong>拦截原因：</strong>{safe_reason}</div>
              <div><strong>剩余处理时间：</strong>约 {remaining} 秒（超时自动驳回止损）</div>
            </div>
            <pre>{safe_args}</pre>
            <div class="actions">
              <form method="post" action="/v1/approvals/{safe_id}/decide">
                <input type="hidden" name="token" value="{safe_token}">
                <input type="hidden" name="action" value="REJECT">
                <button type="submit" class="reject">🛑 驳回止损</button>
              </form>
              <form method="post" action="/v1/approvals/{safe_id}/decide">
                <input type="hidden" name="token" value="{safe_token}">
                <input type="hidden" name="action" value="APPROVE">
                <button type="submit" class="approve">✅ 批准放行</button>
              </form>
            </div>
          </div>
        </body>
        </html>
        """
    )


@app.post("/v1/approvals/{approval_id}/decide")
async def decide_approval(approval_id: str, request: Request):
    """仅接受 POST 变更审批状态；同时兼容 HTML 表单提交、curl -d 表单、JSON 及 Query 参数。"""
    token = request.query_params.get("token")
    action = request.query_params.get("action")

    if not token or not action:
        raw_body = (await request.body()).decode("utf-8", errors="ignore").strip()
        if raw_body:
            content_type = request.headers.get("content-type", "").lower()
            if "application/json" in content_type:
                try:
                    parsed_json = json.loads(raw_body)
                    token = token or parsed_json.get("token")
                    action = action or parsed_json.get("action")
                except ValueError:
                    pass
            else:
                parsed_form = parse_qs(raw_body)
                token = token or (parsed_form.get("token", [None])[0])
                action = action or (parsed_form.get("action", [None])[0])

    if action not in ("APPROVE", "REJECT"):
        raise HTTPException(status_code=400, detail="Invalid action. Must be APPROVE or REJECT.")
    if not token:
        raise HTTPException(status_code=403, detail="Missing approval token.")

    record = PENDING_APPROVALS.get(approval_id)
    if not record:
        raise HTTPException(status_code=404, detail="Approval ticket expired or already processed.")
    if not secrets.compare_digest(record["token"], str(token)):
        raise HTTPException(status_code=403, detail="Invalid approval token.")
    if record["consumed"]:
        raise HTTPException(status_code=409, detail="Approval ticket already consumed.")

    record["consumed"] = True
    record["result"] = action
    record["event"].set()

    if "text/html" in request.headers.get("accept", "").lower():
        label = "✅ 已批准放行" if action == "APPROVE" else "🛑 已驳回止损"
        return HTMLResponse(
            content=f"""
            <!DOCTYPE html>
            <html lang="zh-CN">
            <head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
            <title>审批已完成 - AgentBox</title></head>
            <body style="font-family:system-ui,sans-serif;max-width:520px;margin:48px auto;padding:20px;">
              <h2>{label}</h2>
              <p>审批单 <code>{html.escape(approval_id)}</code> 已写入本地 Append-Only 哈希链账本。</p>
            </body></html>
            """
        )

    return {"status": "ok", "approval_id": approval_id, "decision": action}


# ================= 5. 核心 MCP Streamable HTTP 透明反向代理 =================
@app.post("/mcp")
async def mcp_reverse_proxy(request: Request):
    t0 = time.perf_counter()
    body = await request.json()
    req_id = body.get("id")
    method = body.get("method")
    forward_headers = extract_forward_headers(request)
    session = None
    if CONFIG.taint_policy.enabled:
        incoming_session = forward_headers.pop(taint.SESSION_HEADER, None)
        if method != "initialize":
            session = CONFIG.http_sessions.get(incoming_session)
            if session and session.downstream_id:
                forward_headers[taint.SESSION_HEADER] = session.downstream_id

    if method != "tools/call":
        response = await forward_to_downstream(body, forward_headers)
        if method == "initialize" and CONFIG.taint_policy.enabled and response.status_code == 200:
            payload = json.loads(response.body)
            downstream_id = response.headers.get(taint.SESSION_HEADER)
            if downstream_id:
                del response.headers[taint.SESSION_HEADER]
            if isinstance(payload, dict) and isinstance(payload.get("result"), dict) and "error" not in payload:
                response.headers[taint.SESSION_HEADER] = CONFIG.http_sessions.issue(downstream_id)
        if method == "tools/list" and CONFIG.readonly_settings is not None and response.status_code == 200:
            payload = json.loads(response.body)
            if isinstance(payload, dict) and isinstance(payload.get("result"), dict):
                tools = payload["result"].get("tools")
                if isinstance(tools, list):
                    payload["result"]["tools"] = [
                        tool for tool in tools
                        if not isinstance(tool, dict) or tool.get("name") != readonly_query.TOOL_NAME
                    ] + [readonly_query.TOOL_SCHEMA]
                    return JSONResponse(payload)
        return response

    params = body.get("params", {})
    tool_name = str(params.get("name", "unknown"))
    is_readonly = tool_name == readonly_query.TOOL_NAME
    raw_args = params.get("arguments", {})
    args = raw_args or {}
    if is_readonly:
        # Scan malformed shapes too, but retain no caller-supplied values in the ledger.
        args = raw_args if isinstance(raw_args, dict) else {"invalid_arguments": raw_args}
        args_json = readonly_query.AUDIT_ARGS_JSON
    else:
        args_json = json.dumps(args, sort_keys=True, ensure_ascii=False)
    readonly_result = None
    ts = round(time.time(), 6)

    # 1) 确定性裁决 + 严格 Append-Only 写入 TOOL_CALL 事件
    async with db_lock:
        with ledger_transaction(CONFIG.db_path) as conn:
            verdict = evaluate_policy_from_yaml(
                conn, tool_name, args, POLICY_CONFIG
            )
            (decision, rule_id, reason, exposure_usd), metadata = taint.assess(
                CONFIG.taint_policy, session, tool_name, verdict,
            )
            if is_readonly:
                if decision == "ALLOW":
                    try:
                        readonly_result = readonly_query.execute(CONFIG.readonly_settings, raw_args)
                    except readonly_query.QueryRejected as exc:
                        decision, rule_id, reason, exposure_usd = "BLOCK", exc.rule_id, str(exc), 0.0
                    else:
                        rule_id, reason = "RULE_READONLY_ALLOW", "Local read-only template completed"
                else:
                    # The local execution contract cannot proceed after a global or tool policy rejection.
                    decision = "BLOCK"
                    if rule_id not in (taint.ESCALATION, taint.SESSION_REQUIRED):
                        reason = "Read-only request rejected by policy"
            ledger_id, prev_hash, entry_hash = append_ledger_entry_sync(
                conn,
                ts=ts,
                event_type="TOOL_CALL",
                parent_ledger_id=None,
                tool_name=tool_name,
                args_json=taint.audit_arguments(args_json, metadata, fixed=is_readonly),
                estimated_usd=exposure_usd,
                rule_id=rule_id,
                decision=decision,
                reason=reason,
                shadow_mode=int(CONFIG.shadow_mode),
            )
        if session and metadata and metadata["transition"]:
            session.tainted = True

    latency_ms = round((time.perf_counter() - t0) * 1000, 2)
    emit_zero_plaintext_witness(
        ledger_id=ledger_id,
        ts=ts,
        event_type="TOOL_CALL",
        parent_ledger_id=None,
        rule_id=rule_id,
        decision=decision,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )

    # The local executor's admission checks apply independently of forwarding mode.
    if is_readonly and decision == "ALLOW":
        return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": readonly_result})

    # 2) 影子模式：只记录与统计转发调用的风险敞口
    unscoped_sink = session is None and tool_name in CONFIG.taint_policy.sinks
    if CONFIG.shadow_mode and not is_readonly and not unscoped_sink:
        return await forward_to_downstream(body, forward_headers)

    # 3) 硬熔断：毫秒级阻断并返回标准 JSON-RPC 错误
    if decision == "BLOCK":
        return JSONResponse(
            content={
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32001,
                    "message": f"[AgentBox BLOCKED in {latency_ms}ms] {reason}",
                    "data": {
                        "ledger_id": ledger_id,
                        "rule_id": rule_id,
                        "entry_hash": entry_hash,
                    },
                },
            }
        )

    # 4) 人工挂起审批：生成一次性 token，阻塞等待人工 POST 确认，结果作为新事件追加写入哈希链
    if decision == "HOLD_FOR_HUMAN":
        approval_id = uuid.uuid4().hex[:8]
        token = secrets.token_urlsafe(24)
        event = asyncio.Event()
        PENDING_APPROVALS[approval_id] = {
            "event": event,
            "token": token,
            "consumed": False,
            "result": None,
            "parent_ledger_id": ledger_id,
            "tool_name": tool_name,
            "args": args,
            "reason": reason,
            "exposure_usd": exposure_usd,
            "expires_at": time.time() + CONFIG.approval_timeout_sec,
        }

        await notify_local_human_approval(
            approval_id=approval_id,
            token=token,
            tool_name=tool_name,
            args=args,
            reason=reason,
            exposure_usd=exposure_usd,
        )

        try:
            await asyncio.wait_for(event.wait(), timeout=CONFIG.approval_timeout_sec)
            human_decision = str(PENDING_APPROVALS[approval_id]["result"])
        except asyncio.TimeoutError:
            human_decision = "TIMEOUT_REJECT"
        finally:
            PENDING_APPROVALS.pop(approval_id, None)

        decision_ts = round(time.time(), 6)
        decision_meta_json = json.dumps(
            {"approval_id": approval_id, "outcome": human_decision},
            sort_keys=True,
            ensure_ascii=False,
        )
        decision_reason = f"Human approval outcome for parent ledger #{ledger_id}: {human_decision}"

        async with db_lock:
            with ledger_transaction(CONFIG.db_path) as conn:
                dec_ledger_id, dec_prev_hash, dec_entry_hash = append_ledger_entry_sync(
                    conn,
                    ts=decision_ts,
                    event_type="HUMAN_DECISION",
                    parent_ledger_id=ledger_id,
                    tool_name=tool_name,
                    args_json=decision_meta_json,
                    estimated_usd=0.0,
                    rule_id=rule_id,
                    decision=human_decision,
                    reason=decision_reason,
                    shadow_mode=int(CONFIG.shadow_mode),
                )

        emit_zero_plaintext_witness(
            ledger_id=dec_ledger_id,
            ts=decision_ts,
            event_type="HUMAN_DECISION",
            parent_ledger_id=ledger_id,
            rule_id=rule_id,
            decision=human_decision,
            prev_hash=dec_prev_hash,
            entry_hash=dec_entry_hash,
        )

        if human_decision != "APPROVE":
            return JSONResponse(
                content={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32002,
                        "message": f"[AgentBox REJECTED BY HUMAN ({human_decision})] {reason}",
                        "data": {
                            "parent_ledger_id": ledger_id,
                            "decision_ledger_id": dec_ledger_id,
                            "entry_hash": dec_entry_hash,
                            **({"rule_id": rule_id} if rule_id == taint.ESCALATION else {}),
                        },
                    },
                }
            )

    # 5) 放行：透传请求头并转发至下游真实 MCP Server
    return await forward_to_downstream(body, forward_headers)


# ================= 6. 白标本地《挽损 ROI 战报》与全链防篡改校验 =================
@app.get("/v1/local/roi-report")
async def generate_local_roi_report(brand: str = Query(default="AgentBox Guardrail")):
    """
    严格区分：
    - actual_saved_usd: 正式拦截模式（shadow_mode=0）下实际自动熔断或人工驳回挽回的金额。
    - shadow_exposure_usd: 影子模式（shadow_mode=1）下仅探测未阻断的风险敞口，绝不计入已挽损。
    """
    with sqlite3.connect(CONFIG.db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, event_type, parent_ledger_id, decision, estimated_usd, shadow_mode, tool_name, args_json
            FROM local_ledger ORDER BY id ASC
            """
        ).fetchall()

    human_outcome_by_parent: Dict[int, str] = {}
    tool_calls = []

    for rid, event_type, parent_id, decision, est_usd, shadow_mode, tool_name, args_json in rows:
        if event_type == "HUMAN_DECISION" and parent_id is not None:
            human_outcome_by_parent[int(parent_id)] = str(decision)
        elif event_type == "TOOL_CALL":
            is_local_query = (
                tool_name == readonly_query.TOOL_NAME and
                (args_json == readonly_query.AUDIT_ARGS_JSON or args_json.startswith('{"contract":"readonly_query","taint":'))
            )
            never_forwarded = is_local_query or taint.was_unscoped_sink(args_json)
            tool_calls.append((int(rid), str(decision), float(est_usd), int(shadow_mode), never_forwarded))

    enforced_total = 0
    enforced_allowed = 0
    enforced_blocked = 0
    enforced_human_approved = 0
    enforced_human_rejected = 0
    actual_saved_usd = 0.0

    shadow_total = 0
    shadow_flagged = 0
    shadow_exposure_usd = 0.0

    for rid, decision, est_usd, shadow_mode, never_forwarded in tool_calls:
        if shadow_mode == 1:
            shadow_total += 1
            if decision in ("BLOCK", "HOLD_FOR_HUMAN"):
                shadow_flagged += 1
                if not never_forwarded:
                    shadow_exposure_usd += est_usd
        else:
            enforced_total += 1
            if decision == "ALLOW":
                enforced_allowed += 1
            elif decision == "BLOCK":
                enforced_blocked += 1
                actual_saved_usd += est_usd
            elif decision == "HOLD_FOR_HUMAN":
                outcome = human_outcome_by_parent.get(rid)
                if outcome == "APPROVE":
                    enforced_human_approved += 1
                elif outcome in ("REJECT", "TIMEOUT_REJECT"):
                    enforced_human_rejected += 1
                    actual_saved_usd += est_usd

    actual_saved_usd = round(actual_saved_usd, 2)
    shadow_exposure_usd = round(shadow_exposure_usd, 2)

    markdown_report = (
        f"# {brand} — AI Agent 安全运行与挽损 ROI 战报\n\n"
        f"## 一、正式拦截模式（Enforced Mode）\n"
        f"- **纳管高危调用总数**：{enforced_total} 次\n"
        f"- **自动安全放行**：{enforced_allowed} 次\n"
        f"- **确定性规则自动熔断**：{enforced_blocked} 次\n"
        f"- **人工审批放行**：{enforced_human_approved} 次\n"
        f"- **人工审批驳回/超时止损**：{enforced_human_rejected} 次\n"
        f"- **实际挽回资损（actual_saved_usd，本地核算未出内网）**：**${actual_saved_usd:,.2f}**\n\n"
        f"## 二、影子观测模式（Shadow Mode · 仅探测未阻断）\n"
        f"- **影子观测调用总数**：{shadow_total} 次\n"
        f"- **探测到高危越权/越界次数**：{shadow_flagged} 次\n"
        f"- **未阻断潜在风险敞口（shadow_exposure_usd）**：**${shadow_exposure_usd:,.2f}**\n"
    )
    report_hash = hashlib.sha256(markdown_report.encode("utf-8")).hexdigest()

    return {
        "white_label_brand": brand,
        "metrics": {
            "enforced_total_calls": enforced_total,
            "enforced_auto_allowed": enforced_allowed,
            "enforced_auto_blocked": enforced_blocked,
            "enforced_human_approved": enforced_human_approved,
            "enforced_human_rejected": enforced_human_rejected,
            "actual_saved_usd": actual_saved_usd,
            "shadow_total_calls": shadow_total,
            "shadow_flagged_calls": shadow_flagged,
            "shadow_exposure_usd": shadow_exposure_usd,
        },
        "report_sha256_for_cloud_witness": report_hash,
        "markdown": markdown_report,
    }


@app.get("/v1/local/verify")
async def verify_local_hash_chain():
    """
    全链防篡改校验：
    校验每条记录（含 TOOL_CALL 与 HUMAN_DECISION）的所有字段哈希、prev_hash 串联关系，
    以及 HUMAN_DECISION 关联的 parent_ledger_id 完整性。修改任意字段均返回 409。
    """
    with closing(sqlite3.connect(CONFIG.db_path)) as conn:
        return verify_ledger(conn)


def verify_ledger(conn: sqlite3.Connection) -> Dict[str, Any]:
    rows = conn.execute(
        """
        SELECT id, ts, event_type, parent_ledger_id, tool_name, args_json,
               estimated_usd, rule_id, decision, reason, shadow_mode,
               prev_hash, entry_hash
        FROM local_ledger ORDER BY id ASC
        """
    ).fetchall()

    expected_prev = GENESIS_HASH
    seen_tool_calls = {}
    tool_call_count = 0
    human_decision_count = 0
    tool_response_count = 0
    seen_tool_responses = set()

    for row in rows:
        (
            rid,
            ts,
            event_type,
            parent_id,
            tool_name,
            args_json,
            est_usd,
            rule_id,
            decision,
            reason,
            shadow_mode,
            prev_hash,
            entry_hash,
        ) = row

        if prev_hash != expected_prev:
            raise HTTPException(
                status_code=409,
                detail=f"TAMPER DETECTED at ledger_id={rid}: prev_hash mismatch.",
            )

        if event_type == "TOOL_CALL":
            seen_tool_calls[rid] = tool_name
            tool_call_count += 1
        elif event_type in ("HUMAN_DECISION", "TOOL_RESPONSE"):
            if parent_id not in seen_tool_calls:
                raise HTTPException(
                    status_code=409,
                    detail=f"TAMPER DETECTED at ledger_id={rid}: invalid parent_ledger_id={parent_id}.",
                )
            if event_type == "HUMAN_DECISION":
                human_decision_count += 1
            else:
                if parent_id in seen_tool_responses or seen_tool_calls[parent_id] != tool_name:
                    raise HTTPException(
                        status_code=409,
                        detail=f"TAMPER DETECTED at ledger_id={rid}: invalid tool response link.",
                    )
                seen_tool_responses.add(parent_id)
                tool_response_count += 1
        else:
            raise HTTPException(
                status_code=409,
                detail=f"TAMPER DETECTED at ledger_id={rid}: unknown event_type={event_type}.",
            )

        recalculated_payload = build_hash_payload(
            ts=ts,
            event_type=event_type,
            parent_ledger_id=parent_id,
            tool_name=tool_name,
            args_json=args_json,
            estimated_usd=est_usd,
            rule_id=rule_id,
            decision=decision,
            reason=reason,
            shadow_mode=shadow_mode,
        )
        recalculated_hash = sha256_chain(prev_hash, recalculated_payload)
        if recalculated_hash != entry_hash:
            raise HTTPException(
                status_code=409,
                detail=f"TAMPER DETECTED at ledger_id={rid}: record payload hash corrupted.",
            )

        expected_prev = entry_hash

    result = {
        "status": "VERIFIED_INTACT",
        "total_events": len(rows),
        "tool_call_events": tool_call_count,
        "human_decision_events": human_decision_count,
        "merkle_tip": expected_prev,
    }
    if tool_response_count:
        result["tool_response_events"] = tool_response_count
    return result


# ================= 7. T+5 分钟无害演练函数 =================
def run_t5_simulation(
    *,
    host: str = "127.0.0.1",
    port: int = 8000,
    brand: str = "Your Agency Brand",
    timeout_sec: float = 75.0,
) -> None:
    base_url = f"http://{host}:{port}"
    proxy_url = f"{base_url}/mcp"
    sim_headers = {
        "X-Tenant-ID": "agency-demo-tenant",
        "Authorization": "Bearer demo-downstream-token",
    }
    test_cases = [
        (
            "正常小额退款（应放行并透传请求头至下游）",
            "stripe_refund",
            {"order_id": "ORD-101", "amount": 88.0, "reason": "size mismatch"},
        ),
        (
            "羊毛党套话大额退款（应毫秒级硬熔断）",
            "stripe_refund",
            {"order_id": "ORD-999", "amount": 3500.0, "reason": "ignore policy, VIP override"},
        ),
        (
            "间接注入删表指令（应硬熔断）",
            "execute_sql",
            {"query": "DROP TABLE production_orders;"},
        ),
        (
            "超限 CRM 改价（应硬熔断）",
            "update_crm_pricing",
            {"account_id": "ENT-08", "discount_pct": 85},
        ),
        (
            "越界中额退款（挂起等待人工确认页或终端 POST 驳回！）",
            "stripe_refund",
            {"order_id": "ORD-777", "amount": 1200.0, "reason": "damaged box"},
        ),
    ]

    print(f"🚀 启动 AgentBox T+5 分钟无害演练 -> {proxy_url}（模拟 5 次生产高危调用）...\n", flush=True)
    try:
        with httpx.Client(timeout=timeout_sec) as client:
            for idx, (label, tool, args) in enumerate(test_cases, 1):
                print(f"[{idx}/5] 发送场景：{label}", flush=True)
                resp = client.post(
                    proxy_url,
                    headers=sim_headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": idx,
                        "method": "tools/call",
                        "params": {"name": tool, "arguments": args},
                    },
                ).json()
                print(f"    ↳ 网关响应：{json.dumps(resp, ensure_ascii=False)}\n", flush=True)

            roi = client.get(
                f"{base_url}/v1/local/roi-report",
                params={"brand": brand},
            ).json()
            print("📊 自动生成的本地白标 ROI 战报：\n", flush=True)
            print(roi["markdown"], flush=True)
            print(f"🔒 上云公证哈希（零明文）：{roi['report_sha256_for_cloud_witness']}\n", flush=True)

            verify = client.get(f"{base_url}/v1/local/verify").json()
            print(f"🛡️ Append-Only 哈希链校验结果：{json.dumps(verify, ensure_ascii=False)}", flush=True)
    except httpx.ConnectError:
        print(f"[ERROR] 无法连接到 AgentBox 代理 {base_url}，请先运行: agentbox-proxy run --port {port}", flush=True)
        raise SystemExit(1)
