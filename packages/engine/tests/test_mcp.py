"""Smoke tests for the Tripwire MCP gateway server."""

from pathlib import Path

from tripwire.mcp_server import create_mcp_server


def test_mcp_server_registers_all_guarded_tools(tmp_path: Path) -> None:
    server = create_mcp_server(db_path=tmp_path / "mcp.rl", workspace=tmp_path / "ws")
    tool_names = {t.name for t in server._tool_manager.list_tools()}
    assert {
        "read_file",
        "write_file",
        "redact_secrets",
        "http_post",
        "run_shell",
        "inspect_audit_graph",
    }.issubset(tool_names)
