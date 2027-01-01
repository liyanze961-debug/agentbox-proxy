# AgentBox Proxy
[![M8ven Score](https://m8ven.ai/badge/mcp/liyanze961-debug-agentbox-proxy-4f33qm?v=cf379938dc66922b9399a7b58e7e88ad)](https://m8ven.ai/mcp/liyanze961-debug-agentbox-proxy-4f33qm?s=readme)

**A Deterministic Circuit Breaker & Tamper-Evident Black Box for Production MCP AI Agents.**

> **中文简介**：专为生产级 AI Agent（MCP Streamable HTTP / Tool Calling）打造的**零明文出境安全阀与不可篡改审计黑匣子**。通过确定性规则拦截越权退款、删库、群发邮件、CRM 乱改价等高危写操作，支持本地直连飞书/Slack 二次确认审批、严格 Append-Only SHA-256 哈希链存证，以及面向 AI 实施商（Agency）的白标挽损 ROI 战报。

![24 秒本地演示，展示规则硬熔断、浏览器审批驳回和账本验链](docs/assets/agentbox-demo.gif)

> 这段 24 秒演示自动录制于 `127.0.0.1` 合成演练，依次展示规则硬熔断、在真实本地浏览器审批页点击「驳回止损」，以及 `/v1/local/verify` 返回 `VERIFIED_INTACT`。<br>
> 画面中的 `$12,200` 是规则估算值，仅用于演练，非生产真实收益。

## Benchmark（可一键复现）

本地合成对抗基准，使用默认策略与示例污点配置。

| 指标 | 本次实测 |
| --- | ---: |
| 总样本 | 128（8 轮） |
| 风险样本拦截率 | 100.00%（40/40） |
| 正常业务误判率 | 9.09%（8/88） |
| 单次裁决 P50 / P95 | 0.156 / 0.205 ms |
| 临时 SQLite 账本 | `VERIFIED_INTACT`（128 条，WAL） |

复现命令：`agentbox-proxy bench`。用 `--runs N` 调整完整样本轮数（每轮 16 条）。拦截率包含硬拦截和挂起审批；裁决计时包含策略、污点决策和 SQLite 限流查询，不包含工具执行、网络或账本写入。实测延迟随机器与负载变化。

SQL 用例使用不可执行的风险关键词标记和只读字符串字面量。这些数字仅代表这组合成样本的规则结果，不代表真实攻击防护率。欢迎提交 PR 扩展用例。

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](#license)
[![Python 3.10-3.13](https://img.shields.io/badge/python-3.10%20--%203.13-blue.svg)](#quickstart-3-commands-to-full-e2e-drill)

**丢给 AI 一句话自动装配**：“按 [AI 接入指南](docs/AI_QUICKSTART.md) 为我现有的 MCP 服务接入 AgentBox Proxy，保留现有配置，先用影子模式验证一个无害调用。”

[Stdio wrap setup](#ai-client-stdio-configuration) · [Agent skill](SKILL.md) · [LLM index](llms.txt)

---

## Architecture: Zero-Plaintext Dual Plane

Business arguments, customer PII, refund amounts, and API keys **never leave your VPC**. Only irreversible SHA-256 chain hashes and rule IDs are emitted for external witnessing.

```text
+---------------------------------------------------------------------------+
|                     DATA PLANE (100% Inside Customer VPC)                 |
|                                                                           |
|   [AI Agent / Dify / n8n / LangGraph]                                     |
|                    |  MCP Streamable HTTP (JSON-RPC 2.0)                  |
|                    v                                                      |
|   +-------------------------------------------------------------------+   |
|   |                   agentbox-proxy (Deterministic Engine)              |   |
|   |  1. YAML Hard Rules (Caps / Regex / Sliding-Window Rate Limit)    |   |
|   |  2. Append-Only SQLite Hash Chain (TOOL_CALL + HUMAN_DECISION)    |   |
|   |  3. Local White-Label ROI Engine (actual_saved vs shadow_exposure)|   |
|   +--------+-------------------------------------+--------------------+   |
|            | ALLOW (Headers Forwarded)           | HOLD_FOR_HUMAN         |
|            v                                     v                        |
|   [Downstream Prod MCP]             [Local Feishu/Slack Webhook Card]     |
|   (Stripe / SQL / CRM / Mail)       (GET Confirm Page -> One-Time POST)   |
+--------------------------------------------------+------------------------+
                                                   |
                   ZERO-PLAINTEXT OUTBOUND ONLY    |
             {ledger_id, ts, event_type, rule_id,  |
              decision, prev_hash, entry_hash}     v
+---------------------------------------------------------------------------+
|                 CONTROL & WITNESS PLANE (Optional Cloud)                  |
|    Third-Party Timestamp Witnessing  |  Threat Signature Policy Packs     |
+---------------------------------------------------------------------------+
```

## Quickstart (3 Commands to Full E2E Drill)

### Option A: Zero-Install via `uvx` or `pip`

```bash
# Install from source (or PyPI once published)
pip install -e .

# Or run directly with uvx:
# uvx --from . agentbox-proxy --help
```

Open 3 terminals to run the complete T+5 minute drill:

```bash
# Terminal 1: Generate default policy.yaml & start the built-in 4-tool high-risk MCP sandbox
agentbox-proxy init
agentbox-proxy sandbox --port 9000

# Terminal 2: Start AgentBox Proxy in Enforced Mode (add --shadow for Shadow Mode)
agentbox-proxy run --port 8000 --downstream http://127.0.0.1:9000/mcp

# Terminal 3: Fire 5 simulated production attacks & print white-label ROI + hash verification
agentbox-proxy simulate --port 8000 --brand "Acme AI Agency"
```

When Scenario #5 ($1,200 Stripe refund) pauses for human approval, open the printed confirmation URL in your browser (anti-preload read-only `GET` page) or execute the printed one-time-token `curl -X POST` command to `REJECT` and save the funds.

### Option B: Docker One-Liner

```bash
docker build -t agentbox-proxy .
docker run --rm -p 8000:8000 \
  -v $(pwd)/policy.yaml:/app/policy.yaml:ro \
  -v $(pwd)/data:/data \
  -e DOWNSTREAM_MCP_URL=http://host.docker.internal:9000/mcp \
  agentbox-proxy run --port 8000 --policy /app/policy.yaml
```

## Local latency benchmark

The Windows loopback run measured 30 sequential enforced hard blocks after five warm-up calls. Six batches of five used fresh SQLite ledgers to avoid the rate limit.

| Measurement | Min | p50 | p95 | Max |
| --- | ---: | ---: | ---: | ---: |
| Proxy internal decision and SQLite commit | 3.36 ms | 3.88 ms | 5.29 ms | 5.88 ms |
| Windows loopback HTTP end-to-end | 4.53 ms | 5.41 ms | 25.68 ms | 34.16 ms |

Five of 30 HTTP samples took at least 10 ms. The end-to-end measurement includes local connection setup when needed and excludes real network traffic and human approval wait time. These figures are a synthetic local loopback baseline only. Any production SLA requires separate measurements.

## Local regression tests

The v0.4.0 local suite passed 42/42 tests. From the repository root, run `python -m unittest discover -s tests -v` in the project environment. On Windows, set `PYTHONUTF8=1` before running the tests.

The opt-in [read-only query contract](docs/readonly-query-contract.md) currently supports local SQLite with a fixed server-side template and typed parameters.
Binding labels as values avoids the false positives that raw-SQL keyword matching produced for the tested string literals.

## CLI Reference

| Command | Description |
| :--- | :--- |
| `agentbox-proxy init [--force]` | Copy the bundled `default_policy.yaml` into `./policy.yaml` (safe no-overwrite by default). |
| `agentbox-proxy sandbox --port 9000` | Launch the built-in 4-tool mock MCP server (`stripe_refund`, `execute_sql`, `send_bulk_email`, `update_crm_pricing`). |
| `agentbox-proxy run [options]` | Start the transparent MCP proxy. Supports `--port`, `--downstream`, `--shadow`, `--policy`, `--db`, `--public-url`, `--feishu-webhook`. |
| `agentbox-proxy simulate --port 8000` | Run the 5-scenario harmless drill, then fetch local ROI report & hash-chain integrity check. |
| `agentbox-proxy wrap --policy policy.yaml --db stdio.db -- CMD ARGS...` | Launch a local stdio MCP server, evaluate tool calls and screen their responses. |
| `agentbox-proxy doctor --db agentbox_local.db` | Check Python, the policy, SQLite WAL mode and the integrity of an existing ledger. |
| `agentbox-proxy dry-run stripe_refund '{"amount":25}'` | Preview the matching rule, decision and elapsed time without calling a tool or appending a ledger event. |
| `agentbox-proxy bench [--runs N]` | Evaluate synthetic samples and verify a temporary WAL ledger. |

### Session taint tracking

Add `taint_sources` and `taint_sensitive_sinks` to the policy to opt in. A source call marks its MCP session as tainted. A sensitive sink that would otherwise be allowed then requires approval under `RULE_TAINT_ESCALATION_01`. Stronger policy decisions still apply. HTTP uses the session ID returned by initialization. Each stdio wrapper has its own session. See [taint, doctor and dry-run examples](docs/AI_QUICKSTART.md#session-taint-and-local-diagnostics).

## AI client stdio configuration

Replace the example paths with your own policy, ledger and MCP executable paths. These examples start in shadow mode. See the [AI quickstart](docs/AI_QUICKSTART.md) for HTTP examples and enforcement steps.

Stdio withholds tool responses that match a configured credential pattern in both modes. The ledger records the response decision without saving the response text.

**Codex** (`~/.codex/config.toml`)

```toml
[mcp_servers.agentbox]
command = "agentbox-proxy"
args = ["wrap", "--policy", "/absolute/path/policy.yaml", "--db", "/absolute/path/stdio.db", "--shadow", "--", "python", "/absolute/path/mcp_server.py"]
```

**Claude Code**

```sh
claude mcp add --transport stdio agentbox -- agentbox-proxy wrap --policy /absolute/path/policy.yaml --db /absolute/path/stdio.db --shadow -- python /absolute/path/mcp_server.py
```

**Cursor / Antigravity**. Merge this entry into Cursor’s `mcp.json` or the `mcp_config.json` path shown in Antigravity’s MCP settings.

```json
{
  "mcpServers": {
    "agentbox": {
      "command": "agentbox-proxy",
      "args": ["wrap", "--policy", "/absolute/path/policy.yaml", "--db", "/absolute/path/stdio.db", "--shadow", "--", "python", "/absolute/path/mcp_server.py"]
    }
  }
}
```

## Core Guarantees

1. **Deterministic Rules (No LLM-Judging-LLM)**
   Configured in `policy.yaml`: hard caps, sliding-window anti-loop rate limiter, destructive SQL regex, and credential leak regex.
2. **Strict Append-Only Hash Chain (HTTP 409 on Any Tampering)**
   Zero `UPDATE` statements. Both `TOOL_CALL` and `HUMAN_DECISION` (linked via `parent_ledger_id`) are chained via SHA-256. Altering a single digit in SQLite immediately fails verification:
   ```bash
   curl -i http://127.0.0.1:8000/v1/local/verify
   ```
3. **Preload-Proof & Replay-Proof Human Approvals**
   Feishu/Slack webhook cards point only to a read-only `GET` confirmation page (`PUBLIC_BASE_URL`) carrying a one-time cryptographic token. State transitions require explicit `POST` submission and are immediately marked consumed.
4. **White-Label Local ROI Report (Built for AI Agencies)**
   Separates Enforced actual savings (`actual_saved_usd`) from Shadow Mode unblocked exposure (`shadow_exposure_usd`), rendered 100% locally:

```markdown
# Acme AI Agency — AI Agent 安全运行与挽损 ROI 战报

## 一、正式拦截模式（Enforced Mode）
- **纳管高危调用总数**：5 次
- **自动安全放行**：1 次
- **确定性规则自动熔断**：3 次
- **人工审批放行**：0 次
- **人工审批驳回/超时止损**：1 次
- **实际挽回资损（actual_saved_usd，本地核算未出内网）**：**$12,200.00**

## 二、影子观测模式（Shadow Mode · 仅探测未阻断）
- **影子观测调用总数**：0 次
- **探测到高危越权/越界次数**：0 次
- **未阻断潜在风险敞口（shadow_exposure_usd）**：**$0.00**
```

## License

MIT License. Free to self-host, audit, and integrate into your production MCP stack.
