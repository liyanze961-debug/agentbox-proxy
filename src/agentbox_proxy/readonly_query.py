"""Server-owned SQLite read-only templates."""

import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path


TOOL_NAME = "agentbox_readonly_query"
TEMPLATE_ID = "sample_label_by_value"
AUDIT_ARGS_JSON = '{"contract":"readonly_query"}'
MAX_LABEL_BYTES = 64
LOOKUP_SQL = "SELECT label FROM sample_labels WHERE label COLLATE BINARY = ? LIMIT 1"
TOOL_SCHEMA = {
    "name": TOOL_NAME,
    "description": "Look up a sample report label using a fixed, local read-only SQLite template.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "template": {"const": TEMPLATE_ID},
            "parameters": {
                "type": "object",
                "properties": {
                    "label": {
                        "type": "string", "minLength": 1, "maxLength": MAX_LABEL_BYTES,
                        "description": "The UTF-8 encoding may use at most 64 bytes.",
                    },
                },
                "required": ["label"],
                "additionalProperties": False,
            },
        },
        "required": ["template", "parameters"],
        "additionalProperties": False,
    },
}


@dataclass(frozen=True)
class Settings:
    database: Path

    @classmethod
    def from_policy(cls, value, policy_dir: Path):
        if value is None:
            return None
        if (
            not isinstance(value, dict)
            or set(value) != {"database", "templates"}
            or not isinstance(value["database"], str)
            or not value["database"].strip()
            or value["templates"] != [TEMPLATE_ID]
        ):
            raise ValueError("readonly_query requires a database path and the supported template list")
        database = (policy_dir / Path(value["database"]).expanduser()).resolve()
        return cls(database)


class QueryRejected(Exception):
    def __init__(self, rule_id: str, message: str):
        super().__init__(message)
        self.rule_id = rule_id


def _label(arguments) -> str:
    if not isinstance(arguments, dict) or set(arguments) != {"template", "parameters"}:
        raise QueryRejected("RULE_READONLY_ARGUMENTS", "Expected only template and parameters")
    if arguments["template"] != TEMPLATE_ID:
        raise QueryRejected("RULE_READONLY_TEMPLATE", "Unknown read-only template")
    parameters = arguments["parameters"]
    if not isinstance(parameters, dict) or set(parameters) != {"label"}:
        raise QueryRejected("RULE_READONLY_ARGUMENTS", "Expected exactly one label parameter")
    label = parameters["label"]
    if not isinstance(label, str):
        raise QueryRejected("RULE_READONLY_ARGUMENTS", "The label must be a string")
    try:
        if 0 < len(label) <= MAX_LABEL_BYTES and len(label.encode("utf-8")) <= MAX_LABEL_BYTES:
            return label
    except UnicodeError:
        raise QueryRejected("RULE_READONLY_ARGUMENTS", "The label must be valid UTF-8") from None
    raise QueryRejected("RULE_READONLY_LENGTH", "The label must contain 1 to 64 UTF-8 bytes")


def _authorize(action, table, column, database, source):
    if action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if (
        action == sqlite3.SQLITE_READ
        and (database, table, column, source) == ("main", "sample_labels", "label", None)
    ):
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def validate(settings: Settings | None, arguments) -> str:
    if settings is None:
        raise QueryRejected("RULE_READONLY_DISABLED", "The local read-only tool is disabled")
    return _label(arguments)


def execute(settings: Settings | None, arguments):
    label = validate(settings, arguments)
    try:
        uri = settings.database.as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=0.25)) as conn:
            conn.execute("PRAGMA query_only = ON")
            if conn.execute("PRAGMA query_only").fetchone() != (1,):
                raise QueryRejected("RULE_READONLY_DATABASE", "The read-only database could not be used")
            conn.set_authorizer(_authorize)
            row = conn.execute(LOOKUP_SQL, (label,)).fetchone()
    except (sqlite3.Error, ValueError, OSError):
        raise QueryRejected("RULE_READONLY_DATABASE", "The read-only database rejected the query") from None

    if row is not None and row != (label,):
        raise QueryRejected("RULE_READONLY_DATABASE", "The read-only database returned an unexpected result")
    result = {"rows": [{"sample_label": row[0]}] if row is not None else []}
    return {
        "structuredContent": result,
        "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}],
    }
