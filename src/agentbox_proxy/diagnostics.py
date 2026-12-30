"""Read-only command-line checks and policy previews."""

import json
import platform
import sqlite3
import sys
import time
from contextlib import closing, nullcontext
from pathlib import Path

import yaml
from fastapi import HTTPException

from agentbox_proxy import readonly_query, server, taint


def _configuration(path: Path):
    policy = server.load_policy(path)
    taint_policy = taint.Policy.from_yaml(policy)
    readonly_settings = readonly_query.Settings.from_policy(policy.get("readonly_query"), path.parent)
    return policy, taint_policy, readonly_settings


def _read_only(path: Path):
    return closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5.0))


def _write(result):
    print(json.dumps(result, ensure_ascii=True, indent=2))


def doctor(policy_path, db_path):
    policy = server.resolve_policy_path(policy_path)
    ledger = server.resolve_ledger_path(db_path)
    python_ok = (3, 10) <= sys.version_info[:2] < (3, 14)
    checks = {
        "python": {"version": platform.python_version(), "supported": python_ok},
        "policy": {"path": str(policy)},
        "sqlite": {"version": sqlite3.sqlite_version, "journal_mode": None, "wal": False},
        "ledger": {"path": str(ledger)},
    }
    try:
        _configuration(policy)
    except (OSError, ValueError, RuntimeError, yaml.YAMLError):
        checks["policy"]["status"] = "INVALID"
    else:
        checks["policy"]["status"] = "OK"

    try:
        with _read_only(ledger) as conn:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            checks["sqlite"].update(journal_mode=mode, wal=mode == "wal")
            checks["ledger"].update(server.verify_ledger(conn))
    except HTTPException as exc:
        checks["ledger"].update(status="TAMPER_DETECTED", detail=exc.detail)
    except (sqlite3.Error, ValueError, OSError):
        checks["ledger"]["status"] = "UNAVAILABLE"

    ok = (
        python_ok and checks["policy"]["status"] == "OK"
        and checks["sqlite"]["wal"] and checks["ledger"]["status"] == "VERIFIED_INTACT"
    )
    _write({"status": "OK" if ok else "ERROR", **checks})
    return 0 if ok else 1


def dry_run(tool_name, arguments, policy_path, db_path, *, tainted=False):
    try:
        args = json.loads(arguments)
        if not isinstance(args, dict) or not tool_name.strip():
            raise ValueError("Expected a tool name and JSON object")
        policy_path = server.resolve_policy_path(policy_path)
        policy, taint_policy, readonly_settings = _configuration(policy_path)
        ledger = server.resolve_ledger_path(db_path)
        history_exists = ledger.is_file()
        session = taint.Session(tainted=tainted)

        start = time.perf_counter()
        with _read_only(ledger) if history_exists else nullcontext() as conn:
            verdict = server.evaluate_policy_from_yaml(conn, tool_name, args, policy)
            (decision, rule_id, reason, exposure), metadata = taint.assess(taint_policy, session, tool_name, verdict)
            if tool_name == readonly_query.TOOL_NAME:
                if decision == "ALLOW":
                    try:
                        readonly_query.validate(readonly_settings, args)
                    except readonly_query.QueryRejected as exc:
                        decision, rule_id, reason, exposure = "BLOCK", exc.rule_id, str(exc), 0.0
                    else:
                        rule_id, reason = "RULE_READONLY_ALLOW", "Read-only arguments passed validation"
                else:
                    decision = "BLOCK"
        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
    except (ValueError, RuntimeError, OSError, sqlite3.Error, yaml.YAMLError, TypeError, AttributeError):
        _write({"status": "ERROR", "message": "Invalid dry-run arguments, policy, or ledger"})
        return 1

    _write({
        "status": "OK",
        "tool_name": tool_name,
        "decision": decision,
        "rule_id": rule_id,
        "reason": reason,
        "estimated_usd": exposure,
        "elapsed_ms": elapsed_ms,
        "rate_history": "read_only_ledger" if history_exists else "empty",
        "taint_state": metadata["state"] if metadata else ("TAINTED" if tainted and taint_policy.enabled else "CLEAN"),
    })
    return 0
