"""Deterministic exporter from persistent Relate .rl store to WASM JSON bundle."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from tripwire.interceptor import FIXTURE_EPOCH
from tripwire.policies import DEFAULT_POLICIES
from tripwire.store import TripwireStore

# Absolute home paths must never reach a published artifact.
_ABS_USER_PATH = re.compile(r"/(?:home|Users)/[^/\"\s]+/")


def _scrub(value: Any, roots: list[tuple[str, str]]) -> Any:
    """Recursively replace host-specific absolute paths with portable placeholders."""
    if isinstance(value, str):
        for root, replacement in roots:
            if root and root in value:
                value = value.replace(root, replacement)
        return _ABS_USER_PATH.sub("/<local>/", value)
    if isinstance(value, list):
        return [_scrub(v, roots) for v in value]
    if isinstance(value, dict):
        return {k: _scrub(v, roots) for k, v in value.items()}
    return value


def _extract_scenario_bundle(store: TripwireStore, session_row: dict[str, Any]) -> dict[str, Any]:
    sid = session_row["id"]
    nodes_by_id: dict[str, dict[str, Any]] = {
        sid: {"id": sid, "label": "Session", "properties": session_row}
    }
    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def add_edge(src: str, rel_type: str, dst: str, props: dict[str, Any] | None = None) -> None:
        key = (src, rel_type, dst)
        if key in seen_edges:
            return
        seen_edges.add(key)
        edges.append(
            {
                "id": f"{src}__{rel_type}__{dst}",
                "type": rel_type,
                "from_id": src,
                "to_id": dst,
                "properties": props or {},
            }
        )

    # 1. ToolCalls in session
    tc_rows = store.execute(
        """
        MATCH (s:Session {id: $sid})-[:CONTAINS]->(tc:ToolCall)
        RETURN tc
        ORDER BY tc.seq ASC
        """,
        {"sid": sid},
    )
    tc_ids = []
    for row in tc_rows:
        tc = row["tc"]
        tc_id = tc["id"]
        tc_ids.append(tc_id)
        nodes_by_id[tc_id] = {"id": tc_id, "label": "ToolCall", "properties": tc}
        add_edge(sid, "CONTAINS", tc_id)

    # 2. Agents executing ToolCalls + DELEGATED_TO chains
    agent_rows = store.execute(
        """
        MATCH (s:Session {id: $sid})-[:CONTAINS]->(tc:ToolCall)<-[:EXECUTED]-(a:Agent)
        RETURN a, tc.id AS tc_id
        """,
        {"sid": sid},
    )
    agent_ids: set[str] = set()
    for row in agent_rows:
        a = row["a"]
        aid = a["id"]
        agent_ids.add(aid)
        nodes_by_id[aid] = {"id": aid, "label": "Agent", "properties": a}
        add_edge(aid, "EXECUTED", row["tc_id"])

    if agent_ids:
        del_rows = store.execute(
            """
            MATCH (p:Agent)-[r:DELEGATED_TO]->(c:Agent)
            WHERE c.id IN $aids OR p.id IN $aids
            RETURN p, r, c
            """,
            {"aids": list(agent_ids)},
        )
        for row in del_rows:
            p, c, r = row["p"], row["c"], row["r"]
            nodes_by_id[p["id"]] = {"id": p["id"], "label": "Agent", "properties": p}
            nodes_by_id[c["id"]] = {"id": c["id"], "label": "Agent", "properties": c}
            add_edge(p["id"], "DELEGATED_TO", c["id"], r)

    # 3. NEXT edges
    next_rows = store.execute(
        """
        MATCH (s:Session {id: $sid})-[:CONTAINS]->(t1:ToolCall)-[:NEXT]->(t2:ToolCall)
        RETURN t1.id AS from_id, t2.id AS to_id
        """,
        {"sid": sid},
    )
    for row in next_rows:
        add_edge(row["from_id"], "NEXT", row["to_id"])

    # 4. READS / WRITES / SENDS_TO Resources
    for rel_type in ("READS", "WRITES", "SENDS_TO"):
        res_rows = store.execute(
            f"""
            MATCH (s:Session {{id: $sid}})-[:CONTAINS]->(tc:ToolCall)-[:{rel_type}]->(r:Resource)
            RETURN tc.id AS tc_id, r
            """,
            {"sid": sid},
        )
        for row in res_rows:
            r = row["r"]
            nodes_by_id[r["id"]] = {"id": r["id"], "label": "Resource", "properties": r}
            add_edge(row["tc_id"], rel_type, r["id"])

    # 5. DERIVED_FROM edges between Resources
    der_rows = store.execute(
        """
        MATCH (s:Session {id: $sid})-[:CONTAINS]->(tc:ToolCall)
        MATCH (r1:Resource)-[d:DERIVED_FROM {via_call_id: tc.id}]->(r2:Resource)
        RETURN r1, d, r2
        """,
        {"sid": sid},
    )
    for row in der_rows:
        r1, r2, d = row["r1"], row["r2"], row["d"]
        nodes_by_id[r1["id"]] = {"id": r1["id"], "label": "Resource", "properties": r1}
        nodes_by_id[r2["id"]] = {"id": r2["id"], "label": "Resource", "properties": r2}
        add_edge(r1["id"], "DERIVED_FROM", r2["id"], d)

    # 6. BLOCKED_BY Policy edges
    blk_rows = store.execute(
        """
        MATCH (s:Session {id: $sid})-[:CONTAINS]->(tc:ToolCall)-[b:BLOCKED_BY]->(pol:Policy)
        RETURN tc.id AS tc_id, b, pol
        """,
        {"sid": sid},
    )
    for row in blk_rows:
        pol = row["pol"]
        nodes_by_id[pol["id"]] = {"id": pol["id"], "label": "Policy", "properties": pol}
        add_edge(row["tc_id"], "BLOCKED_BY", pol["id"], row["b"])

    # Build timeline steps
    steps = []
    for row in tc_rows:
        tc = row["tc"]
        blk = next((e for e in edges if e["from_id"] == tc["id"] and e["type"] == "BLOCKED_BY"), None)
        steps.append(
            {
                "seq": tc["seq"],
                "call_id": tc["id"],
                "tool": tc["tool"],
                "args_summary": tc["args_summary"],
                "decision": tc["decision"],
                "latency_ms": tc["latency_ms"],
                "blocked_by": blk["to_id"] if blk else None,
                "hop_count": blk["properties"].get("hop_count") if blk else None,
                "lineage": blk["properties"].get("lineage") if blk else None,
                "explanation": blk["properties"].get("explanation") if blk else None,
            }
        )

    return {
        "session_id": sid,
        "title": session_row.get("scenario", sid),
        "workspace": session_row.get("workspace", ""),
        "nodes": list(nodes_by_id.values()),
        "edges": edges,
        "steps": steps,
    }


def export_wasm_bundle(
    store_path: str | Path,
    output_path: str | Path,
    web_public_path: str | Path | None = None,
) -> dict[str, Any]:
    """Export a persistent Relate store into a deterministic WASM JSON bundle."""
    store_path = Path(store_path)
    with TripwireStore(store_path) as store:
        sessions = store.execute("MATCH (s:Session) RETURN s ORDER BY s.id ASC")
        scenarios = [_extract_scenario_bundle(store, row["s"]) for row in sessions]
        stats = store.stats()
        latest = store.execute("MATCH (t:ToolCall) RETURN max(t.timestamp) AS m")[0]["m"]

    roots = [(str(store_path.resolve().parent), "."), (str(Path.cwd()), ".")]
    bundle = {
        "metadata": {
            # Derived from the store so re-exports are byte-identical.
            "generated_at": latest or FIXTURE_EPOCH.isoformat(),
            "source_store": store_path.name,
            "stats": stats,
        },
        "policies": [p.model_dump() for p in DEFAULT_POLICIES],
        "scenarios": scenarios,
    }
    bundle = _scrub(bundle, roots)

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(bundle, indent=2)
    out.write_text(payload, encoding="utf-8")

    if web_public_path is not None:
        pub = Path(web_public_path)
        pub.parent.mkdir(parents=True, exist_ok=True)
        pub.write_text(payload, encoding="utf-8")

    return bundle
