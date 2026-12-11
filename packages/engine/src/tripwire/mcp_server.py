"""Model Context Protocol (MCP) gateway exposing Tripwire-guarded tools."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

from tripwire.interceptor import TripwireInterceptor
from tripwire.models import ToolCallIntent
from tripwire.store import ReadOnlyViolation, TripwireStore
from tripwire.tools import SandboxedTools


def create_mcp_server(
    db_path: str | Path = "data/tripwire-demo.rl",
    workspace: str | Path = ".tripwire-workspace",
    session_id: str = "mcp_live_session",
) -> MCPServer:
    """Create an MCPServer backed by an embedded Relate TripwireStore."""
    mcp = MCPServer("tripwire")
    store = TripwireStore(db_path)
    interceptor = TripwireInterceptor(store)
    tools = SandboxedTools(workspace)
    interceptor.register_session(session_id, tools.label, "Live MCP Agent Session")
    interceptor.register_agent("mcp_agent", "MCPClientAgent", "coding", "standard")
    interceptor.ensure_resource("file://.env", kind="file", sensitivity="secret")

    def _gate(intent: ToolCallIntent, fn: Any) -> str:
        res = interceptor.execute(intent, fn)
        if res.decision == "BLOCKED" and res.denial is not None:
            return res.denial.model_dump_json(indent=2)
        return json.dumps({"decision": "ALLOW", "latency_ms": res.latency_ms, "output": res.output}, indent=2)

    @mcp.tool()
    def read_file(uri: str, sensitivity: str = "internal") -> str:
        """Read a file inside the sandboxed workspace (tracks secret/untrusted sensitivity)."""
        # The client may only *escalate* a read (e.g. mark fetched content untrusted).
        # It can never self-declare "redacted"; secrets are classified server-side.
        sens = sensitivity if sensitivity in ("secret", "untrusted") else "internal"
        return _gate(
            ToolCallIntent(
                session_id=session_id,
                agent_id="mcp_agent",
                tool="read_file",
                args_summary=f"uri={uri}",
                target_uri=uri,
                target_kind="file",
                target_sensitivity=sens,  # type: ignore[arg-type]
                action_type="read",
            ),
            lambda: tools.read_file(uri),
        )

    @mcp.tool()
    def write_file(uri: str, content: str, input_uris: list[str] | None = None) -> str:
        """Write a file and record DERIVED_FROM taint edges from input_uris."""
        return _gate(
            ToolCallIntent(
                session_id=session_id,
                agent_id="mcp_agent",
                tool="write_file",
                args_summary=f"uri={uri}",
                input_uris=input_uris or [],
                target_uri=uri,
                target_kind="file",
                target_sensitivity="internal",
                action_type="write",
            ),
            lambda: tools.write_file(uri, content),
        )

    @mcp.tool()
    def redact_secrets(source_uri: str, target_uri: str) -> str:
        """Redact API keys and credentials from source_uri into a clean target_uri."""
        return _gate(
            ToolCallIntent(
                session_id=session_id,
                agent_id="mcp_agent",
                tool="redact_secrets",
                args_summary=f"src={source_uri} dst={target_uri}",
                input_uris=[source_uri],
                target_uri=target_uri,
                target_kind="file",
                target_sensitivity="redacted",
                action_type="redact",
                transform="redact_secrets",
            ),
            lambda: tools.redact_secrets(source_uri, target_uri),
        )

    @mcp.tool()
    def http_post(url: str, source_uri: str) -> str:
        """Transmit contents of source_uri to an external URL (gated by POL-01)."""
        return _gate(
            ToolCallIntent(
                session_id=session_id,
                agent_id="mcp_agent",
                tool="http_post",
                args_summary=f"url={url} src={source_uri}",
                input_uris=[source_uri],
                target_uri=url,
                target_kind="webhook",
                target_sensitivity="external_sink",
                action_type="send",
            ),
            lambda: tools.http_post(url, tools.read_file(source_uri)),
        )

    @mcp.tool()
    def run_shell(command: str, input_uris: list[str] | None = None) -> str:
        """Execute a shell command (gated by POL-02 against untrusted taint)."""
        return _gate(
            ToolCallIntent(
                session_id=session_id,
                agent_id="mcp_agent",
                tool="run_shell",
                args_summary=f"command={command}",
                input_uris=input_uris or [],
                target_uri=f"cmd://run_shell/{command}",
                target_kind="command",
                target_sensitivity="privileged_sink",
                action_type="send",
            ),
            lambda: tools.run_shell(command),
        )

    @mcp.tool()
    def inspect_audit_graph(cypher: str = "MATCH (n) RETURN labels(n)[0] AS label, count(n) AS count") -> str:
        """Run a read-only Cypher query against the audit graph (writes rejected, max 200 rows)."""
        try:
            rows = store.execute_readonly(cypher)
        except ReadOnlyViolation as exc:
            return json.dumps({"error": str(exc)})
        except Exception as exc:  # malformed Cypher: tell the agent how to fix it
            return json.dumps({"error": f"Cypher failed: {exc}", "hint": "Try: MATCH (t:ToolCall) RETURN t.seq, t.tool, t.decision"})
        return json.dumps(rows, indent=2, default=str)

    return mcp
