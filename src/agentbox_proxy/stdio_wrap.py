"""Newline-delimited MCP transport over a locally launched child process."""

import json
import math
import os
import queue
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from dataclasses import dataclass

from agentbox_proxy import readonly_query, server, taint


AUDIT_ARGS = '{"transport":"stdio"}'
CHILD_ERROR = -32003


class ChildFailed(Exception):
    pass


@dataclass
class Pending:
    rpc_id: object
    tool_name: str | None = None
    ledger_id: int | None = None


def _invalid_constant(value):
    raise ValueError("Non-JSON numeric constant")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON member")
        result[key] = value
    return result


def _decode(line):
    message = json.loads(line.decode("utf-8"), parse_constant=_invalid_constant, object_pairs_hook=_unique_object)
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        raise ValueError("Expected a JSON-RPC 2.0 object")
    if "id" in message and message["id"] is not None and type(message["id"]) not in (int, float, str):
        raise ValueError("Invalid JSON-RPC ID")
    if type(message.get("id")) is float and not math.isfinite(message["id"]):
        raise ValueError("Invalid JSON-RPC ID")
    if "method" in message:
        if not isinstance(message["method"], str) or "result" in message or "error" in message:
            raise ValueError("Invalid JSON-RPC request")
    elif "id" not in message or ("result" in message) == ("error" in message):
        raise ValueError("Invalid JSON-RPC response")
    return message


def _read(fd, source, events):
    buffer = bytearray()
    try:
        while chunk := os.read(fd, 65536):
            start = 0
            while (end := chunk.find(b"\n", start)) != -1:
                buffer.extend(chunk[start:end + 1])
                events.put((source, bytes(buffer)))
                buffer.clear()
                start = end + 1
            buffer.extend(chunk[start:])
        if buffer:
            events.put((source, bytes(buffer)))
    except OSError:
        events.put(("pipe_error", source))
    finally:
        events.put((source, None))


def _write(stream, outbound, events):
    try:
        while True:
            line = outbound.get()
            if line is None:
                break
            stream.write(line if line.endswith(b"\n") else line + b"\n")
            stream.flush()
        stream.close()
    except OSError:
        events.put(("pipe_error", "child input"))


def _emit(stdout, line):
    stdout.write(line if line.endswith(b"\n") else line + b"\n")
    stdout.flush()


def _error(stdout, rpc_id, code, message, **data):
    payload = {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}}
    if data:
        payload["error"]["data"] = data
    _emit(stdout, json.dumps(payload, ensure_ascii=True).encode("utf-8"))


class Bridge:
    def __init__(self, stdout, outbound):
        self.stdout = stdout
        self.outbound = outbound
        self.pending = {}
        self.shadow = server.CONFIG.shadow_mode
        self.session = taint.Session() if server.CONFIG.taint_policy.enabled else None

    def audit(self, conn, tool, decision, rule, reason, exposure=0.0, *, parent=None, metadata=None):
        return server.append_ledger_entry_sync(
            conn, ts=time.time(), event_type="TOOL_CALL" if parent is None else "TOOL_RESPONSE",
            parent_ledger_id=parent, tool_name=tool, args_json=taint.audit_arguments(AUDIT_ARGS, metadata, fixed=True),
            estimated_usd=exposure, rule_id=rule, decision=decision, reason=reason,
            shadow_mode=int(self.shadow),
        )

    def admit_tool(self, message):
        params = message.get("params")
        args = params.get("arguments", {}) if isinstance(params, dict) else None
        tool = params.get("name") if isinstance(params, dict) else None
        try:
            valid_tool = isinstance(tool, str) and bool(tool.encode("utf-8"))
        except UnicodeError:
            valid_tool = False
        malformed = not valid_tool or not isinstance(args, dict)
        if not valid_tool:
            tool = "<invalid>"
        local_only = tool == readonly_query.TOOL_NAME
        with server.ledger_transaction(server.CONFIG.db_path) as conn:
            if malformed:
                verdict = ("BLOCK", "RULE_STDIO_ARGUMENTS", "Expected a tool name and object arguments", 0.0)
            elif local_only:
                verdict = ("BLOCK", "RULE_STDIO_HTTP_ONLY", "This tool requires the local HTTP proxy", 0.0)
            else:
                verdict = server.evaluate_policy_from_yaml(conn, tool, args, server.POLICY_CONFIG)
            (decision, rule, reason, exposure), metadata = taint.assess(
                server.CONFIG.taint_policy, self.session, tool, verdict,
            )
            ledger_id, _, entry_hash = self.audit(conn, tool, decision, rule, reason, exposure, metadata=metadata)
        if self.session and metadata and metadata["transition"]:
            self.session.tainted = True
        if decision == "ALLOW" or (self.shadow and not malformed and not local_only):
            return Pending(message.get("id"), tool, ledger_id)
        if "id" in message:
            hold = decision == "HOLD_FOR_HUMAN"
            _error(
                self.stdout, message["id"], -32002 if hold else -32001,
                "Human approval is required; use the HTTP approval workflow" if hold else "Tool call blocked by policy",
                ledger_id=ledger_id, rule_id=rule, entry_hash=entry_hash,
            )
        return None

    def client_message(self, line):
        try:
            message = _decode(line)
        except json.JSONDecodeError:
            _error(self.stdout, None, -32700, "Parse error")
            return
        except (ValueError, RecursionError):
            _error(self.stdout, None, -32600, "Invalid request")
            return
        expects_reply = "method" in message and "id" in message
        rpc_id = message.get("id")
        if expects_reply and rpc_id in self.pending:
            _error(self.stdout, None, -32600, "A request with this ID is already pending")
            return
        pending = (
            self.admit_tool(message)
            if message.get("method") == "tools/call"
            else Pending(rpc_id)
        )
        if pending is None:
            return
        if expects_reply:
            self.pending[rpc_id] = pending
        self.outbound.put(line)

    def child_message(self, line):
        try:
            message = _decode(line)
        except (ValueError, RecursionError):
            raise ChildFailed("Downstream wrote an invalid MCP message") from None
        if "method" in message:
            _emit(self.stdout, line)
            return
        rpc_id = message["id"]
        pending = self.pending.get(rpc_id)
        if pending is None:
            raise ChildFailed("Downstream returned an unmatched JSON-RPC response")
        if pending.tool_name is not None:
            field = "result" if "result" in message else "error"
            leak = server.evaluate_sensitive_leak(message[field], server.POLICY_CONFIG)
            rule = leak[1] if leak else "RULE_STDIO_RESPONSE_ALLOW"
            reason = "Downstream response withheld by the sensitive data rule" if leak else "Downstream response released"
            with server.ledger_transaction(server.CONFIG.db_path) as conn:
                ledger_id, _, entry_hash = self.audit(
                    conn, pending.tool_name, "BLOCK" if leak else "ALLOW", rule, reason,
                    parent=pending.ledger_id,
                )
            if leak:
                _error(self.stdout, rpc_id, -32001, reason, rule_id=rule, ledger_id=ledger_id, entry_hash=entry_hash)
                del self.pending[rpc_id]
                return
        del self.pending[rpc_id]
        _emit(self.stdout, line)

    def fail_pending(self, message):
        if not self.pending:
            _error(self.stdout, None, CHILD_ERROR, message)
            return
        for pending in self.pending.values():
            details = {}
            if pending.tool_name is not None:
                try:
                    with server.ledger_transaction(server.CONFIG.db_path) as conn:
                        ledger_id, _, entry_hash = self.audit(
                            conn, pending.tool_name, "BLOCK", "RULE_STDIO_DOWNSTREAM", message,
                            parent=pending.ledger_id,
                        )
                    details = {"ledger_id": ledger_id, "entry_hash": entry_hash, "rule_id": "RULE_STDIO_DOWNSTREAM"}
                except sqlite3.Error:
                    pass
            _error(self.stdout, pending.rpc_id, CHILD_ERROR, message, **details)


def _stop_child(child):
    if os.name == "nt":
        if child.poll() is None:
            try:
                subprocess.run(
                    ["taskkill.exe", "/PID", str(child.pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
                )
            except (OSError, subprocess.TimeoutExpired):
                pass
    else:
        try:
            os.killpg(child.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    try:
        child.wait(timeout=2)
    except subprocess.TimeoutExpired:
        if os.name == "nt":
            child.kill()
        else:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        child.wait()


def wrap(command):
    """Keep stdout reserved for JSON-RPC. The child inherits stderr."""
    stdin, stdout = sys.stdin.buffer, sys.stdout.buffer
    if os.name == "nt":
        import msvcrt

        msvcrt.setmode(stdin.fileno(), os.O_BINARY)
        msvcrt.setmode(stdout.fileno(), os.O_BINARY)
    try:
        child = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None,
            start_new_session=os.name != "nt",
        )
    except (OSError, ValueError):
        _error(stdout, None, CHILD_ERROR, "Could not start downstream MCP process")
        return 1

    events = queue.Queue()
    outbound = queue.Queue()
    bridge = Bridge(stdout, outbound)
    try:
        for stream, source in ((stdin, "client"), (child.stdout, "child")):
            threading.Thread(target=_read, args=(stream.fileno(), source, events), daemon=True).start()
        threading.Thread(target=_write, args=(child.stdin, outbound, events), daemon=True).start()
        drain_deadline = None
        while True:
            if drain_deadline is not None and time.monotonic() >= drain_deadline:
                if bridge.pending:
                    raise ChildFailed("Downstream did not finish pending requests after client EOF")
                return 0
            try:
                source, line = events.get(timeout=0.1)
            except queue.Empty:
                if child.poll() is not None:
                    raise ChildFailed("Downstream MCP process exited")
                continue
            if source == "pipe_error":
                raise ChildFailed("Could not communicate with downstream MCP process")
            if source == "client":
                if line is None:
                    outbound.put(None)
                    drain_deadline = time.monotonic() + 5.0
                else:
                    bridge.client_message(line)
            elif line is None:
                if drain_deadline is not None and not bridge.pending and child.wait(timeout=1) == 0:
                    return 0
                raise ChildFailed("Downstream MCP process closed stdout")
            else:
                bridge.child_message(line)
    except (ChildFailed, sqlite3.Error, subprocess.TimeoutExpired) as exc:
        if isinstance(exc, ChildFailed):
            message = str(exc)
        elif isinstance(exc, sqlite3.Error):
            message = "The AgentBox ledger is unavailable"
        else:
            message = "Downstream did not exit after closing stdout"
        bridge.fail_pending(message)
        return 1
    except BrokenPipeError:
        return 1
    except KeyboardInterrupt:
        return 130
    finally:
        outbound.put(None)
        _stop_child(child)
