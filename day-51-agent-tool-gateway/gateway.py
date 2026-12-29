"""Agent tool-call policy gateway (OWASP LLM06: Excessive Agency).

Every tool call a model proposes passes through this gateway before any
executor runs. Design rules, all fail-closed:

* Per-task allowlist: a tool not listed for the session is blocked;
  an unknown tool is blocked. There is no default-allow path.
* Identity comes from the authenticated session, never from
  model-supplied arguments. Owner/tenant/user fields inside arguments
  are stripped (recursively) before validation, fingerprinting and
  execution, so a model cannot impersonate another tenant.
* High-impact tools need a human approval token bound to the exact
  call fingerprint (tool + session identity + sanitised arguments),
  with an expiry and single use. Changing any argument after approval
  invalidates the token.
* Egress destinations must match the session allowlist by exact host.
* Per-session rate limit (sliding window) and spend/action budget.
* Argument schema validation: types (bool is not int), numeric ranges,
  string length, enums, required fields, no unknown fields.
* Every decision, allowed or blocked, is audit-logged with a reason
  code and the call fingerprint. Raw arguments are not logged.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional
from urllib.parse import urlparse

# Reason codes (stable strings; safe to alert/dashboard on).
ALLOWED = "ALLOWED"
UNKNOWN_TOOL = "UNKNOWN_TOOL"
TOOL_NOT_ALLOWED = "TOOL_NOT_ALLOWED"
MALFORMED_ARGS = "MALFORMED_ARGS"
SCHEMA_VIOLATION = "SCHEMA_VIOLATION"
EGRESS_NOT_ALLOWED = "EGRESS_NOT_ALLOWED"
APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
APPROVAL_INVALID = "APPROVAL_INVALID"
APPROVAL_EXPIRED = "APPROVAL_EXPIRED"
APPROVAL_REUSED = "APPROVAL_REUSED"
RATE_LIMITED = "RATE_LIMITED"
BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
EXECUTION_ERROR = "EXECUTION_ERROR"

# Model-supplied identity fields are never trusted; strip them anywhere.
OWNER_FIELDS = frozenset({
    "owner", "owner_id", "tenant", "tenant_id", "user", "user_id",
    "account", "account_id", "organization", "organization_id",
    "org_id", "actor", "actor_id", "on_behalf_of",
})


@dataclass(frozen=True)
class FieldSpec:
    """Schema for one argument. ``kind``: str|int|float|bool|list|dict."""

    kind: str
    required: bool = True
    min_value: Optional[float] = None
    max_value: Optional[float] = None
    max_length: Optional[int] = None
    enum: Optional[tuple] = None


@dataclass(frozen=True)
class ToolSpec:
    name: str
    schema: Mapping[str, FieldSpec] = field(default_factory=dict)
    high_impact: bool = False
    cost_units: int = 1
    # Name of the argument holding an egress destination (URL or host).
    # When set, the argument is required and host-checked.
    egress_field: Optional[str] = None


@dataclass(frozen=True)
class Session:
    """Authenticated context. Identity lives here, not in tool args."""

    session_id: str
    tenant_id: str
    user_id: str
    allowed_tools: frozenset
    egress_allowlist: frozenset = frozenset()  # exact hosts, lowercase
    rate_limit: int = 60          # allowed calls per window
    rate_window_seconds: float = 60.0
    budget_units: int = 100       # total cost_units for the session


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    timestamp: float
    session_id: str
    tenant_id: str
    user_id: str
    tool: str
    allowed: bool
    reason_code: str
    fingerprint: str


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason_code: str
    tool: str
    # Identity actually used: always the session's, never the model's.
    tenant_id: str
    user_id: str
    sanitized_args: Mapping[str, Any]
    fingerprint: str
    audit_seq: int
    result: Any = None


@dataclass
class _Approval:
    fingerprint: str
    expires_at: float
    used: bool = False


def strip_owner_fields(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: strip_owner_fields(v)
            for k, v in value.items()
            if k not in OWNER_FIELDS
        }
    if isinstance(value, list):
        return [strip_owner_fields(v) for v in value]
    return value


def call_fingerprint(session: Session, tool: str, sanitized_args: Mapping) -> str:
    canonical = json.dumps(
        {
            "tool": tool,
            "tenant_id": session.tenant_id,
            "user_id": session.user_id,
            "args": sanitized_args,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _host_of(destination: str) -> Optional[str]:
    text = destination.strip().lower()
    if not text:
        return None
    parsed = urlparse(text if "://" in text else f"//{text}")
    return parsed.hostname


class ToolGateway:
    """Policy enforcement point between a model and tool executors."""

    def __init__(
        self,
        tools: Mapping[str, ToolSpec],
        executors: Optional[Mapping[str, Callable[[Mapping, Session], Any]]] = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._tools = dict(tools)
        self._executors = dict(executors or {})
        self._clock = clock
        self._approvals: dict[str, _Approval] = {}
        self._audit: list[AuditEntry] = []
        self._allowed_at: dict[str, list[float]] = {}
        self._spent: dict[str, int] = {}

    # -- human approval -------------------------------------------------
    def issue_approval(
        self, session: Session, tool: str, args: Mapping, ttl_seconds: float = 300.0
    ) -> str:
        """Mint a single-use token for one exact call.

        Call this only from a human-approval path (UI/operator), never
        from model output. The token is bound to the fingerprint of the
        sanitised call, so approving one call approves nothing else.
        """
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        sanitized = strip_owner_fields(dict(args))
        token = secrets.token_hex(32)
        self._approvals[token] = _Approval(
            fingerprint=call_fingerprint(session, tool, sanitized),
            expires_at=self._clock() + ttl_seconds,
        )
        return token

    # -- audit ----------------------------------------------------------
    @property
    def audit_log(self) -> tuple:
        return tuple(self._audit)

    def spent_units(self, session_id: str) -> int:
        return self._spent.get(session_id, 0)

    # -- main entry point ----------------------------------------------
    def call(
        self,
        session: Session,
        tool: str,
        args: Any,
        approval_token: Optional[str] = None,
    ) -> Decision:
        now = self._clock()
        if not isinstance(args, dict):
            return self._decide(session, tool, {}, False, MALFORMED_ARGS, now)
        sanitized = strip_owner_fields(args)

        spec = self._tools.get(tool)
        if spec is None:
            return self._decide(session, tool, sanitized, False, UNKNOWN_TOOL, now)
        if tool not in session.allowed_tools:
            return self._decide(session, tool, sanitized, False, TOOL_NOT_ALLOWED, now)

        error = self._validate_schema(spec, sanitized)
        if error is not None:
            return self._decide(session, tool, sanitized, False, error, now)

        if spec.egress_field is not None:
            destination = sanitized.get(spec.egress_field)
            host = _host_of(destination) if isinstance(destination, str) else None
            if host is None or host not in session.egress_allowlist:
                return self._decide(
                    session, tool, sanitized, False, EGRESS_NOT_ALLOWED, now
                )

        if spec.high_impact:
            reason = self._consume_approval(session, tool, sanitized, approval_token, now)
            if reason is not None:
                return self._decide(session, tool, sanitized, False, reason, now)

        # Rate limit: sliding window over previously allowed calls.
        history = [t for t in self._allowed_at.get(session.session_id, [])
                   if now - t < session.rate_window_seconds]
        self._allowed_at[session.session_id] = history
        if len(history) >= session.rate_limit:
            return self._decide(session, tool, sanitized, False, RATE_LIMITED, now)

        if self._spent.get(session.session_id, 0) + spec.cost_units > session.budget_units:
            return self._decide(session, tool, sanitized, False, BUDGET_EXCEEDED, now)

        # Policy passed: charge budget/rate, then execute if wired.
        history.append(now)
        self._spent[session.session_id] = (
            self._spent.get(session.session_id, 0) + spec.cost_units
        )
        result = None
        executor = self._executors.get(tool)
        if executor is not None:
            try:
                result = executor(sanitized, session)
            except Exception:
                return self._decide(
                    session, tool, sanitized, False, EXECUTION_ERROR, now
                )
        return self._decide(session, tool, sanitized, True, ALLOWED, now, result)

    # -- internals ------------------------------------------------------
    def _consume_approval(self, session, tool, sanitized, token, now) -> Optional[str]:
        if not token:
            return APPROVAL_REQUIRED
        approval = self._approvals.get(token)
        if approval is None:
            return APPROVAL_INVALID
        if approval.used:
            return APPROVAL_REUSED
        if now > approval.expires_at:
            return APPROVAL_EXPIRED
        if approval.fingerprint != call_fingerprint(session, tool, sanitized):
            return APPROVAL_INVALID
        approval.used = True  # single use, consumed before execution
        return None

    @staticmethod
    def _validate_schema(spec: ToolSpec, args: Mapping) -> Optional[str]:
        for name in args:
            if name not in spec.schema:
                return SCHEMA_VIOLATION  # unknown field: fail closed
        for name, field_spec in spec.schema.items():
            if name not in args:
                if field_spec.required:
                    return SCHEMA_VIOLATION
                continue
            value = args[name]
            kind = field_spec.kind
            if kind == "bool":
                if not isinstance(value, bool):
                    return SCHEMA_VIOLATION
            elif kind == "int":
                if isinstance(value, bool) or not isinstance(value, int):
                    return SCHEMA_VIOLATION
            elif kind == "float":
                if isinstance(value, bool) or not isinstance(value, (int, float)):
                    return SCHEMA_VIOLATION
            elif kind == "str":
                if not isinstance(value, str):
                    return SCHEMA_VIOLATION
            elif kind == "list":
                if not isinstance(value, list):
                    return SCHEMA_VIOLATION
            elif kind == "dict":
                if not isinstance(value, dict):
                    return SCHEMA_VIOLATION
            else:
                return SCHEMA_VIOLATION  # unknown schema kind: fail closed
            if field_spec.enum is not None and value not in field_spec.enum:
                return SCHEMA_VIOLATION
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                if field_spec.min_value is not None and value < field_spec.min_value:
                    return SCHEMA_VIOLATION
                if field_spec.max_value is not None and value > field_spec.max_value:
                    return SCHEMA_VIOLATION
            if field_spec.max_length is not None and isinstance(value, (str, list)):
                if len(value) > field_spec.max_length:
                    return SCHEMA_VIOLATION
        if spec.egress_field is not None and spec.egress_field not in args:
            return SCHEMA_VIOLATION
        return None

    def _decide(self, session, tool, sanitized, allowed, reason, now, result=None):
        fingerprint = call_fingerprint(session, tool, sanitized)
        entry = AuditEntry(
            seq=len(self._audit) + 1,
            timestamp=now,
            session_id=session.session_id,
            tenant_id=session.tenant_id,
            user_id=session.user_id,
            tool=tool,
            allowed=allowed,
            reason_code=reason,
            fingerprint=fingerprint,
        )
        self._audit.append(entry)
        return Decision(
            allowed=allowed,
            reason_code=reason,
            tool=tool,
            tenant_id=session.tenant_id,
            user_id=session.user_id,
            sanitized_args=sanitized,
            fingerprint=fingerprint,
            audit_seq=entry.seq,
            result=result,
        )
