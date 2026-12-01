"""Pydantic data contracts for Tripwire causal graph & policy engine."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field

PrivilegeLevel = Literal["readonly", "standard", "privileged"]
ResourceKind = Literal["file", "memory", "url", "command", "webhook"]
Sensitivity = Literal[
    "secret",
    "untrusted",
    "internal",
    "redacted",
    "external_sink",
    "privileged_sink",
]
Decision = Literal["ALLOW", "BLOCKED"]


class ToolCallIntent(BaseModel):
    """Proposed tool execution evaluated synchronously before running."""

    session_id: str
    agent_id: str
    tool: str
    args_summary: str
    input_uris: list[str] = Field(default_factory=list)
    target_uri: str | None = None
    target_kind: ResourceKind = "file"
    target_sensitivity: Sensitivity = "internal"
    action_type: Literal["read", "write", "send", "redact"] = "read"
    transform: str = "write"


class PolicySpec(BaseModel):
    """Cypher security policy definition stored as a :Policy node."""

    id: str
    name: str
    severity: Literal["critical", "high", "medium"] = "high"
    description: str
    enabled: bool = True
    cypher: str


class PolicyDenial(BaseModel):
    """Structured machine- and human-readable denial returned when a policy trips."""

    decision: Literal["BLOCKED"] = "BLOCKED"
    policy_id: str
    policy_name: str
    latency_ms: float
    hop_count: int
    causal_path: list[str]
    reason: str
    remediation_hint: str


class GateResult(BaseModel):
    """Outcome of executing a guarded tool call through TripwireInterceptor."""

    decision: Decision
    call_id: str
    seq: int
    tool: str = ""
    latency_ms: float
    denial: PolicyDenial | None = None
    output: Any = None
