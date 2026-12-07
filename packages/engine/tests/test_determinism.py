"""Fixture artifacts must be reproducible and free of host-specific paths."""

from pathlib import Path
import json
from typing import Any

from tripwire.exporter import export_wasm_bundle
from tripwire.interceptor import TripwireInterceptor
from tripwire.models import ToolCallIntent
from tripwire.scenarios import run_scenarios
from tripwire.store import TripwireStore


def _strip_latency(value: Any) -> Any:
    """Measured latency is live telemetry, so it is excluded from parity checks."""
    if isinstance(value, dict):
        return {k: _strip_latency(v) for k, v in value.items() if "latency" not in k}
    if isinstance(value, list):
        return [_strip_latency(v) for v in value]
    return value


def _build_fixture(base: Path) -> dict[str, Any]:
    base.mkdir(parents=True, exist_ok=True)
    db = base / "demo.rl"
    with TripwireStore(db) as store:
        run_scenarios(store, base / "ws")
    return export_wasm_bundle(db, base / "bundle.json")


def test_demo_graph_is_reproducible(tmp_path: Path) -> None:
    first = _build_fixture(tmp_path / "a")
    second = _build_fixture(tmp_path / "b")

    assert _strip_latency(first) == _strip_latency(second)


def test_call_ids_are_stable(tmp_path: Path) -> None:
    bundle = _build_fixture(tmp_path / "run")

    ids = [step["call_id"] for step in bundle["scenarios"][0]["steps"]]
    assert ids[0].startswith("scen_1_secret_exfil_call_1_")
    assert len(ids) == len(set(ids))


def test_export_scrubs_absolute_workspace_paths(tmp_path: Path) -> None:
    db = tmp_path / "audit.rl"
    with TripwireStore(db) as store:
        interceptor = TripwireInterceptor(store, deterministic=True)
        interceptor.register_session("s1", "/home/alice/secret-project", "Leaky")
        interceptor.register_agent("a1", "Agent", "coder", "standard")
        interceptor.execute(
            ToolCallIntent(
                session_id="s1",
                agent_id="a1",
                tool="read_file",
                args_summary="uri=file://README.md",
                target_uri="file://README.md",
            ),
            lambda: "ok",
        )

    bundle = export_wasm_bundle(db, tmp_path / "bundle.json")
    payload = json.dumps(bundle)

    assert "/home/alice" not in payload
    assert bundle["metadata"]["source_store"] == "audit.rl"


def test_export_is_byte_identical_apart_from_latency(tmp_path: Path) -> None:
    db = tmp_path / "demo.rl"
    with TripwireStore(db) as store:
        run_scenarios(store, tmp_path / "ws")

    export_wasm_bundle(db, tmp_path / "a.json")
    export_wasm_bundle(db, tmp_path / "b.json")

    assert (tmp_path / "a.json").read_bytes() == (tmp_path / "b.json").read_bytes()
