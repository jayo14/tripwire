"""CLI behaviour: a plain demo run must not modify committed fixtures."""

from pathlib import Path

from typer.testing import CliRunner

from tripwire.cli import app


def test_demo_defaults_to_scratch_store(tmp_path: Path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    (repo / "packages").mkdir(parents=True)
    (repo / "data").mkdir()
    fixture = repo / "data" / "tripwire-demo.rl"
    fixture.write_bytes(b"committed-snapshot")

    monkeypatch.chdir(repo)
    result = CliRunner().invoke(app, ["demo", "--scenario", "1"])

    assert result.exit_code == 0, result.output
    assert fixture.read_bytes() == b"committed-snapshot"
    assert (repo / ".tripwire-workspace" / "demo-scratch.rl").exists()


def test_demo_out_writes_to_requested_path(tmp_path: Path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    (repo / "packages").mkdir(parents=True)
    (repo / "data").mkdir()

    monkeypatch.chdir(repo)
    target = tmp_path / "custom.rl"
    result = CliRunner().invoke(app, ["demo", "--scenario", "2", "--out", str(target)])

    assert result.exit_code == 0, result.output
    assert target.exists()
    assert not (repo / "data" / "tripwire-demo.rl").exists()
