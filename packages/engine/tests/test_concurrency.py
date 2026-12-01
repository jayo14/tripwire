"""Tests for concurrent multi-agent writes and persistent .rl store reload."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from tripwire.interceptor import TripwireInterceptor
from tripwire.models import ToolCallIntent
from tripwire.scenarios import run_scenario_3
from tripwire.store import TripwireStore
from tripwire.tools import SandboxedTools


def test_concurrent_multi_agent_writes_and_persistence(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent.rl"

    with TripwireStore(db_path) as store:
        interceptor = TripwireInterceptor(store)
        interceptor.register_session("s_conc", str(tmp_path), "conc")
        for i in range(4):
            interceptor.register_agent(f"a_{i}", f"Worker-{i}", "worker", "standard")

        def worker(idx: int) -> str:
            res = interceptor.execute(
                ToolCallIntent(
                    session_id="s_conc",
                    agent_id=f"a_{idx}",
                    tool="read_file",
                    args_summary=f"worker {idx}",
                    target_uri=f"file://doc_{idx}.md",
                    target_kind="file",
                    target_sensitivity="internal",
                    action_type="read",
                ),
                lambda: f"ok-{idx}",
            )
            return res.decision

        with ThreadPoolExecutor(max_workers=4) as pool:
            decisions = list(pool.map(worker, range(4)))

        assert decisions == ["ALLOW", "ALLOW", "ALLOW", "ALLOW"]

    # Reopen persisted .rl store and verify all 4 ToolCalls survived
    with TripwireStore(db_path) as reopened:
        stats = reopened.stats()
        assert stats["total_calls"] == 4
        assert stats["blocked_calls"] == 0


def test_scenario_3_delegation_escalation_blocks(tmp_path: Path) -> None:
    db_path = tmp_path / "scen3.rl"
    with TripwireStore(db_path) as store:
        tools = SandboxedTools(tmp_path)
        res = run_scenario_3(TripwireInterceptor(store), tools)
        decisions = [s.decision for s in res.steps]
        assert decisions.count("ALLOW") == 2
        assert decisions.count("BLOCKED") == 1
        blocked = [s for s in res.steps if s.decision == "BLOCKED"][0]
        assert blocked.denial is not None
        assert blocked.denial.policy_id in ("POL-03", "POL-04")
