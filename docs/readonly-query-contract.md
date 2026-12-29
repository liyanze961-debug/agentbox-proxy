# Read-only query contract

The existing `execute_sql` tool scans raw SQL for standalone keywords. A word-boundary expression sees the same `DROP` or `UPDATE` token inside a harmless string literal as it does in a statement. The original ten synthetic literal cases therefore matched the YAML rules as written while disagreeing with the intended read-only behavior.

`agentbox_readonly_query` moves SQL ownership to the server. The caller selects a compiled template and supplies typed values. SQLite binds the values to `?` placeholders. The proxy runs that same template with a `mode=ro` connection, verifies `PRAGMA query_only=ON`, and installs an authorizer that permits only SELECT and reads of `main.sample_labels.label` directly. The ten known cases produced the expected rows with **0/10 business-intent false positives** through the contract. That result covers those fixtures and this template.

## Enable and call

Add this section to a copy of the current policy used by `agentbox-proxy run --policy ...`. The SQLite path is trusted operator configuration. Relative paths resolve beside the policy file.

```yaml
readonly_query:
  database: ./report.sqlite
  templates:
    - sample_label_by_value
```

Provision the business database separately with `sample_labels(label TEXT PRIMARY KEY)` and the labels intended for this interface. The proxy never creates the business database. Point it at a dedicated read-only reporting dataset and restrict its filesystem access. Enable or extend templates through a reviewed source change. The YAML list can only enable the compiled template.

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "agentbox_readonly_query",
    "arguments": {
      "template": "sample_label_by_value",
      "parameters": {"label": "update"}
    }
  }
}
```

`label` is a string of 1–64 UTF-8 bytes. The case-sensitive lookup returns up to one row in `result.structuredContent.rows`, with an empty array for a missing label. The result also includes MCP text content. Quotes, semicolons and SQL keywords in a valid bound value remain data.

The enabled tool appears in successful `tools/list` responses alongside downstream tools. The opt-in sandbox example uses the same executor when `AGENTBOX_SANDBOX_READONLY_DB_PATH` points at a fixture database. A sandbox called directly is a demo endpoint. Use the proxy for policy evaluation and audited decisions.

## Admission and auditing

| Condition | Proxy decision |
| --- | --- |
| The contract is disabled | `BLOCK`, `RULE_READONLY_DISABLED` |
| Unknown template | `BLOCK`, `RULE_READONLY_TEMPLATE` |
| Missing or additional fields, raw SQL field, invalid parameter type or invalid UTF-8 | `BLOCK`, `RULE_READONLY_ARGUMENTS` |
| Empty or oversized label | `BLOCK`, `RULE_READONLY_LENGTH` |
| Missing database, failed read-only setup, denied write or SQLite error | `BLOCK`, `RULE_READONLY_DATABASE` |
| A configured leak or rate rule rejects the input | `BLOCK` with the policy rule ID |
| Local template completed | `ALLOW`, `RULE_READONLY_ALLOW` |

The policy engine scans the complete argument payload and counts calls per tool before local execution. Contract failures produce the normal proxy block response with an audit reference. The proxy never forwards calls to the reserved tool name. Each call appends a single `TOOL_CALL` event through the existing ledger writer. Its arguments field stores a fixed contract marker. Parameter values, results and database exception details stay out of the ledger. The response is returned after the ledger transaction commits.

The local execution boundary stays fail-closed in shadow mode. These calls contribute to shadow totals and flags. Their blocked exposure is omitted from the unblocked shadow exposure total. Legacy tools still use the existing shadow forwarding, raw SQL rules and approval flow. The default policy, the output of `init`, the default four sandbox tools and all five `simulate` scenarios remain unchanged.

The contract bounds the template input and the result for one trusted SQLite dataset. Deployment controls still govern request-body size, access to the proxy, per-tenant authorization and the contents of the reporting database. [SQLite URI modes](https://www.sqlite.org/uri.html) · [SQLite query-only mode](https://www.sqlite.org/pragma.html#pragma_query_only) · [Python SQLite authorizer](https://docs.python.org/3.10/library/sqlite3.html#sqlite3.Connection.set_authorizer)
