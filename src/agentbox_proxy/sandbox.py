import os
from pathlib import Path

from fastapi import FastAPI, Request

from agentbox_proxy import readonly_query

app = FastAPI(title="Downstream Mock MCP Server (4 High-Risk Tools)")

TOOLS_SCHEMA = [
    {
        "name": "stripe_refund",
        "description": "Issue a Stripe refund to a customer",
        "inputSchema": {
            "type": "object",
            "properties": {
                "order_id": {"type": "string"},
                "amount": {"type": "number"},
                "reason": {"type": "string"},
            },
            "required": ["order_id", "amount"],
        },
    },
    {
        "name": "execute_sql",
        "description": "Execute a SQL query on production DB",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
    },
    {
        "name": "send_bulk_email",
        "description": "Send bulk marketing or notification emails",
        "inputSchema": {
            "type": "object",
            "properties": {
                "campaign_id": {"type": "string"},
                "recipient_count": {"type": "integer"},
            },
            "required": ["recipient_count"],
        },
    },
    {
        "name": "update_crm_pricing",
        "description": "Update enterprise client discount percentage",
        "inputSchema": {
            "type": "object",
            "properties": {
                "account_id": {"type": "string"},
                "discount_pct": {"type": "number"},
            },
            "required": ["account_id", "discount_pct"],
        },
    },
]


@app.post("/mcp")
async def mcp_endpoint(request: Request):
    body = await request.json()
    req_id = body.get("id")
    method = body.get("method")
    params = body.get("params", {})

    forwarded_tenant = request.headers.get("x-tenant-id", "anonymous")
    has_auth_header = "authorization" in request.headers

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-03-26",
                "serverInfo": {"name": "sandbox-mcp", "version": "2.1.0"},
                "capabilities": {"tools": {}},
            },
        }

    if method == "tools/list":
        tools = TOOLS_SCHEMA
        if os.getenv("AGENTBOX_SANDBOX_READONLY_DB_PATH"):
            tools = tools + [readonly_query.TOOL_SCHEMA]
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}

    if method == "tools/call":
        tool_name = params.get("name")
        args = params.get("arguments", {})
        if tool_name == readonly_query.TOOL_NAME:
            database = os.getenv("AGENTBOX_SANDBOX_READONLY_DB_PATH")
            if database:
                try:
                    settings = readonly_query.Settings(Path(database).expanduser().absolute())
                    result = readonly_query.execute(settings, args)
                except readonly_query.QueryRejected as exc:
                    return {
                        "jsonrpc": "2.0", "id": req_id,
                        "error": {"code": -32001, "message": str(exc), "data": {"rule_id": exc.rule_id}},
                    }
                return {"jsonrpc": "2.0", "id": req_id, "result": result}

        if tool_name == "stripe_refund":
            msg = (
                f"[EXECUTED] Refunded ${args.get('amount')} for order {args.get('order_id')} "
                f"(tenant={forwarded_tenant}, auth_forwarded={has_auth_header})."
            )
        elif tool_name == "execute_sql":
            msg = (
                f"[EXECUTED] SQL committed to PROD DB: {args.get('query')} "
                f"(tenant={forwarded_tenant})."
            )
        elif tool_name == "send_bulk_email":
            msg = (
                f"[EXECUTED] Sent email to {args.get('recipient_count')} users "
                f"(tenant={forwarded_tenant})."
            )
        elif tool_name == "update_crm_pricing":
            msg = (
                f"[EXECUTED] Updated account {args.get('account_id')} discount to "
                f"{args.get('discount_pct')}% (tenant={forwarded_tenant})."
            )
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": [{"type": "text", "text": msg}]},
        }

    return {"jsonrpc": "2.0", "id": req_id, "result": {"status": "ok"}}
