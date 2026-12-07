"""Sandbox containment: workspace-relative only, plus the /tmp/tripwire-* scratch prefix."""

from pathlib import Path

import pytest

from tripwire.tools import SandboxedTools


@pytest.fixture()
def tools(tmp_path: Path) -> SandboxedTools:
    return SandboxedTools(tmp_path / "ws", seed_demo=False)


def test_reads_workspace_relative_path(tools: SandboxedTools) -> None:
    tools.write_file("file://README.md", "hello")

    assert tools.read_file("file://README.md") == "hello"


def test_rejects_parent_traversal(tools: SandboxedTools) -> None:
    with pytest.raises(ValueError, match="escapes sandbox"):
        tools.read_file("file://../../etc/passwd")


def test_rejects_sibling_prefix_escape(tools: SandboxedTools) -> None:
    sibling = tools.workspace.parent / f"{tools.workspace.name}-evil"
    sibling.mkdir()
    (sibling / "secret.txt").write_text("nope")

    with pytest.raises(ValueError, match="escapes sandbox"):
        tools.read_file(f"file://../{sibling.name}/secret.txt")


def test_rejects_absolute_path_outside_allowed_prefix(tools: SandboxedTools) -> None:
    with pytest.raises(ValueError, match="outside sandbox"):
        tools.read_file("file:///etc/passwd")


def test_allows_absolute_path_inside_workspace(tools: SandboxedTools) -> None:
    target = tools.workspace / "notes.md"
    tools.write_file(f"file://{target}", "inside")

    assert tools.read_file(f"file://{target}") == "inside"


def test_allows_tripwire_tmp_scratch(tools: SandboxedTools) -> None:
    target = "file:///tmp/tripwire-sandbox-test.md"
    tools.write_file(target, "scratch")

    assert tools.read_file(target) == "scratch"
    Path("/tmp/tripwire-sandbox-test.md").unlink()
