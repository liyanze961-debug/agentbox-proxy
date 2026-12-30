# Connect AgentBox Proxy to an AI client

Give your agent this request: “Set up AgentBox Proxy for my existing MCP server using this guide. Keep other client entries intact, preserve my credentials in their current location, and verify a harmless call in shadow mode before switching to enforcement.”

## Install and choose a transport

From this checkout, install into your project environment with `python -m pip install .`. Use the resulting `agentbox-proxy` executable path in desktop clients whose PATH differs from your terminal. The examples use placeholders for your local server and policy paths.

1. Run `agentbox-proxy init` to generate `policy.yaml`.
2. Start in **shadow mode** with synthetic or approved test data. Policy matches are recorded and ordinary flagged requests can reach the downstream.
3. Review the local ledger and use a harmless test call to confirm the configuration. Remove `--shadow` and make sure `AGENTBOX_SHADOW_MODE` is unset or false to enforce the policy.

### HTTP

For an existing HTTP MCP server at `127.0.0.1:9000/mcp`, start the proxy and register its local URL with your client.

```sh
agentbox-proxy run --host 127.0.0.1 --port 8000 --downstream http://127.0.0.1:9000/mcp --policy ./policy.yaml --db ./http-ledger.db --shadow
```

For a synthetic downstream, run `agentbox-proxy sandbox --port 9000` before the proxy. Use `http://127.0.0.1:8000/mcp` as the MCP endpoint. Switch modes by restarting the proxy.

- **Codex** uses `url = "http://127.0.0.1:8000/mcp"` under `[mcp_servers.agentbox]` in `~/.codex/config.toml`.
- **Claude Code** uses `claude mcp add --transport http agentbox http://127.0.0.1:8000/mcp`.
- **Cursor** uses `"url": "http://127.0.0.1:8000/mcp"` inside its `mcpServers.agentbox` entry.
- **Antigravity** uses `"serverUrl": "http://127.0.0.1:8000/mcp"` inside its `mcpServers.agentbox` entry. Use the MCP settings UI to locate that installation’s `mcp_config.json`.

### stdio

Use the child executable and arguments from the existing MCP entry. Replace its launch command with the wrapper and put the original command after the second separator if your client has its own `--`.

```sh
agentbox-proxy wrap --policy /absolute/path/policy.yaml --db /absolute/path/stdio-ledger.db --shadow -- python /absolute/path/mcp_server.py
```

Use the [client configuration examples](../README.md#ai-client-stdio-configuration) to merge one entry into your existing configuration. Reconnect the client after changing the mode. The child must speak UTF-8 newline-delimited MCP on stdout and can log to stderr.

## Enforcement and audit boundaries

- Enforced stdio blocks and rate limits are answered locally with JSON-RPC errors. Calls requiring human approval are rejected in enforced stdio, which has no approval channel. Use HTTP for the existing approval workflow.
- A configured credential-pattern match in a correlated tool result or error is withheld in both modes. Ordinary request-policy matches can still reach the downstream in shadow mode. Invalid tool envelopes and the HTTP-only local SQLite template tool are rejected even in shadow mode.
- Stdio records request decisions and correlated response outcomes in the same WAL-backed hash chain. `TOOL_RESPONSE` events carry no result content and do not inflate per-tool rate limits or the request ROI report. Stdio uses a fixed audit marker in place of raw argument values.
- To inspect an existing stdio ledger through `/v1/local/verify` and `/v1/local/roi-report`, run the HTTP proxy on loopback with `--db` pointing to that same local file. Keep the database and SQLite sidecars out of version control. Access to child processes and their stderr remains a local trust boundary.

## Session taint and local diagnostics

Add the optional lists at the top level of a copy of your policy:

```yaml
taint_sources: [shield_fetch, fetch_web]
taint_sensitive_sinks: [stripe_refund, send_bulk_email]
```

AgentBox marks the session when it receives a designated source call, even if another rule rejects that call. A configured sink that would otherwise be allowed requires approval in a tainted session. A stdio wrapper process owns one session and rejects the approval-required request in enforced mode. HTTP returns an AgentBox `Mcp-Session-Id` on successful initialization. Keep sending that ID. The proxy forwards the downstream's original session ID separately when present. An unrecognized or missing ID blocks configured sinks, even in shadow mode. Default policies with no taint lists leave transport behavior unchanged.

Shadow mode records a scoped escalation without enforcing it on legacy forwarded tools. Stdio continues to block sensitive credential matches on correlated tool responses in both modes. The chain includes taint state and a separate audit ID. It excludes the HTTP session bearer value. Session state is process-local and ends on restart, or on eviction from the 1,024-entry HTTP store. Configure authentication at the deployment boundary and use normal sink policy caps for decisions that must survive a new session. [MCP session management](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#session-management)

```sh
agentbox-proxy doctor --policy ./policy.yaml --db ./stdio-ledger.db
agentbox-proxy dry-run stripe_refund '{"amount":25}' --policy ./policy.yaml --db ./stdio-ledger.db --tainted
```

`doctor` reports the Python version, policy validity, SQLite journal mode and ledger integrity. It expects an existing ledger. `dry-run` previews the rule and elapsed policy time with a synthetic session, optionally using existing rate-limit history. It performs no tool or SQLite template execution and appends no audit events.

Configuration references [Codex](https://developers.openai.com/codex/mcp) · [Claude Code](https://code.claude.com/docs/en/mcp) · [Cursor](https://cursor.com/docs/mcp) · [Antigravity](https://antigravity.google/docs/mcp/?tab=cli) · [MCP transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
