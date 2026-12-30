"""Opt-in, in-memory MCP session state with durable audit metadata."""

import json
import secrets
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field


SESSION_HEADER = "mcp-session-id"
ESCALATION = "RULE_TAINT_ESCALATION_01"
SESSION_REQUIRED = "RULE_TAINT_SESSION_REQUIRED"


@dataclass(frozen=True)
class Policy:
    sources: frozenset[str] = frozenset()
    sinks: frozenset[str] = frozenset()

    @property
    def enabled(self):
        return bool(self.sources or self.sinks)

    @classmethod
    def from_yaml(cls, policy):
        lists = []
        for key in ("taint_sources", "taint_sensitive_sinks"):
            names = policy.get(key, [])
            if not isinstance(names, list) or not all(
                isinstance(name, str) and name and name == name.strip() for name in names
            ):
                raise ValueError(f"{key} must be a list of nonempty tool names")
            lists.append(frozenset(names))
        return cls(*lists)


@dataclass
class Session:
    audit_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    tainted: bool = False
    downstream_id: str | None = None


class HttpSessions:
    def __init__(self):
        self.sessions: OrderedDict[str, Session] = OrderedDict()

    def issue(self, downstream_id):
        token = secrets.token_urlsafe(24)
        self.sessions[token] = Session(downstream_id=downstream_id)
        if len(self.sessions) > 1024:
            self.sessions.popitem(last=False)
        return token

    def get(self, token):
        session = self.sessions.get(token)
        if session is not None:
            self.sessions.move_to_end(token)
        return session


def assess(policy: Policy, session: Session | None, tool: str, verdict):
    is_source = tool in policy.sources
    is_sink = tool in policy.sinks
    if not (is_source or is_sink or (session and session.tainted)):
        return verdict, None

    was_tainted = bool(session and session.tainted)
    tainted = was_tainted or is_source
    if is_sink and session is None and verdict[0] != "BLOCK":
        verdict = ("BLOCK", SESSION_REQUIRED, "Initialize an AgentBox MCP session before this call", verdict[3])
    elif is_sink and tainted and verdict[0] == "ALLOW":
        verdict = ("HOLD_FOR_HUMAN", ESCALATION, "Untrusted source observed in this session", verdict[3])
    metadata = {
        "session": session.audit_id if session else None,
        "state": ("TAINTED" if tainted else "CLEAN") if session else "UNSCOPED",
        "source": is_source,
        "sink": is_sink,
        "transition": session is not None and is_source and not was_tainted,
    }
    return verdict, metadata


def audit_arguments(args_json, metadata, *, fixed=False):
    if metadata is None:
        return args_json
    original = json.loads(args_json)
    fields = original if fixed else {"arguments": original}
    return json.dumps({**fields, "taint": metadata}, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def was_unscoped_sink(args_json):
    if '"taint":{"' not in args_json:
        return False
    fields = json.loads(args_json)
    metadata = fields.get("taint") if isinstance(fields, dict) else None
    return isinstance(metadata, dict) and metadata.get("state") == "UNSCOPED" and metadata.get("sink") is True
