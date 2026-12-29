---
name: agentbox-proxy
description: Set up AgentBox Proxy for a local MCP client, wrap an existing stdio or HTTP server, and verify the policy and local ledger before enabling enforcement.
---

# AgentBox Proxy setup

1. Read [the AI quickstart](docs/AI_QUICKSTART.md) and inspect the existing MCP transport. Ask for the target server command or URL if it cannot be determined.
2. Use the project environment and `agentbox-proxy init` to obtain a local policy. Retain the original tool configuration and make a scoped change to the requested client entry. Use explicit executable, policy and ledger paths for GUI clients.
3. Select a loopback HTTP proxy for HTTP transport or place `agentbox-proxy wrap --policy ... --db ... --shadow --` before the existing stdio command. Keep credentials in the original local mechanism.
4. Verify initialization and a harmless tool call in shadow mode. Review the local audit and confirm the intended policy before switching to enforcement. Report startup failures and which client configuration changed.

Shadow mode can forward risky writes. Use test data or an approved downstream. Keep listeners on loopback, keep secrets out of generated files and logs, and require explicit authorization for external exposure. Enforced stdio fails closed for requests that need approval. Use HTTP when human approval is needed.
