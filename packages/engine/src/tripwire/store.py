"""Embedded Relate graph store with thread-safe single-writer actor."""

from __future__ import annotations

from concurrent.futures import Future
from pathlib import Path
import queue
import re
import threading
from typing import Any

import relate

from tripwire.models import PolicySpec

_SCHEMA_INDEXES = [
    "CREATE INDEX FOR (s:Session) ON (s.id)",
    "CREATE INDEX FOR (a:Agent) ON (a.id)",
    "CREATE INDEX FOR (t:ToolCall) ON (t.id)",
    "CREATE INDEX FOR (r:Resource) ON (r.id)",
    "CREATE INDEX FOR (p:Policy) ON (p.id)",
]


_WRITE_KEYWORDS = re.compile(
    r"\b(CREATE|MERGE|SET|DELETE|DETACH|REMOVE|DROP|CALL|LOAD|FOREACH|INDEX|CONSTRAINT)\b",
    re.IGNORECASE,
)
_STRING_LITERAL = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|`[^`]*`")
MAX_READONLY_ROWS = 200


class ReadOnlyViolation(ValueError):
    """Raised when an agent-supplied Cypher statement is not a pure read."""


def assert_read_only(cypher: str) -> None:
    """Reject anything that could mutate the audit graph (including disabling policies)."""
    stripped = _STRING_LITERAL.sub("''", cypher)
    if ";" in stripped:
        raise ReadOnlyViolation("Multiple statements are not allowed; send a single MATCH ... RETURN query.")
    hit = _WRITE_KEYWORDS.search(stripped)
    if hit:
        raise ReadOnlyViolation(
            f"'{hit.group(1).upper()}' is not allowed: the audit graph is read-only for agents. "
            "Use MATCH ... RETURN."
        )


def _normalize_value(val: Any) -> Any:
    """Convert Relate Node/Relationship/Path values into JSON-safe primitives."""
    if isinstance(val, (str, int, float, bool)) or val is None:
        return val
    if isinstance(val, list):
        return [_normalize_value(v) for v in val]
    if isinstance(val, dict):
        return {k: _normalize_value(v) for k, v in val.items()}
    if hasattr(val, "properties"):
        return dict(val.properties)
    return str(val)


class TripwireStore:
    """Thread-safe wrapper around embedded Relate using a dedicated connection thread.

    Relate connections are thread-affine (threadsafety=1) and hold an exclusive
    file lock on `.rl` stores. Routing all Cypher operations through a single
    owner thread preserves single-file `.rl` persistence while supporting
    concurrent multi-agent writes safely.
    """

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._queue: queue.Queue[tuple[str, dict[str, Any], Future[list[dict[str, Any]]]] | None] = queue.Queue()
        self._ready = threading.Event()
        self._init_error: Exception | None = None
        self._closed = False
        self._thread = threading.Thread(target=self._worker_loop, daemon=True, name="tripwire-relate-actor")
        self._thread.start()
        self._ready.wait()
        if self._init_error is not None:
            raise self._init_error
        self._initialize_schema()

    def _worker_loop(self) -> None:
        try:
            conn = relate.connect(self.db_path)
        except Exception as exc:  # pragma: no cover - surfaced in __init__
            self._init_error = exc
            self._ready.set()
            return

        self._ready.set()
        try:
            while True:
                item = self._queue.get()
                if item is None:
                    break
                cypher, params, fut = item
                try:
                    if cypher == "__BATCH_FIRST_MATCH__":
                        queries = params["queries"]
                        matched: dict[str, Any] | None = None
                        for q_id, q_cypher, q_params in queries:
                            cursor_res = conn.execute(q_cypher, q_params)
                            rows = [
                                {k: _normalize_value(v) for k, v in dict(row).items()}
                                for row in cursor_res
                            ]
                            if rows:
                                matched = {"policy_id": q_id, "row": rows[0]}
                                break
                        fut.set_result([matched] if matched else [])
                    else:
                        cursor_res = conn.execute(cypher, params)
                        rows = [
                            {k: _normalize_value(v) for k, v in dict(row).items()}
                            for row in cursor_res
                        ]
                        # Always commit: any heuristic on the statement text misses
                        # MERGE/DELETE/REMOVE and silently drops writes.
                        conn.commit()
                        fut.set_result(rows)
                except Exception as exc:
                    try:
                        conn.rollback()
                    except Exception:
                        pass
                    fut.set_exception(exc)
        finally:
            conn.close()

    def execute(self, cypher: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        """Execute a Cypher statement on the Relate actor thread and return rows."""
        if self._closed:
            raise RuntimeError("TripwireStore is closed.")
        fut: Future[list[dict[str, Any]]] = Future()
        self._queue.put((cypher, params or {}, fut))
        return fut.result()

    def execute_readonly(self, cypher: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        """Run agent-supplied Cypher after rejecting writes; rows are capped for agent context."""
        assert_read_only(cypher)
        rows = self.execute(cypher, params)
        return rows[:MAX_READONLY_ROWS]

    def execute_first_match(
        self, queries: list[tuple[str, str, dict[str, Any]]]
    ) -> dict[str, Any] | None:
        """Evaluate multiple read-only Cypher queries in one actor pass, returning the first match."""
        if self._closed:
            raise RuntimeError("TripwireStore is closed.")
        fut: Future[list[dict[str, Any]]] = Future()
        self._queue.put(("__BATCH_FIRST_MATCH__", {"queries": queries}, fut))
        res = fut.result()
        return res[0] if res else None

    def _initialize_schema(self) -> None:
        for stmt in _SCHEMA_INDEXES:
            try:
                self.execute(stmt)
            except Exception:
                # Index may already exist when reopening a persisted store.
                pass

    def seed_policies(self, policies: list[PolicySpec]) -> None:
        """Upsert the 4 Tripwire policy nodes in the graph."""
        for pol in policies:
            existing = self.execute("MATCH (p:Policy {id: $id}) RETURN p.id AS id", {"id": pol.id})
            if existing:
                self.execute(
                    """
                    MATCH (p:Policy {id: $id})
                    SET p.name = $name,
                        p.severity = $severity,
                        p.description = $description,
                        p.enabled = $enabled
                    """,
                    pol.model_dump(exclude={"cypher"}),
                )
            else:
                self.execute(
                    """
                    CREATE (:Policy {
                        id: $id,
                        name: $name,
                        severity: $severity,
                        description: $description,
                        enabled: $enabled
                    })
                    """,
                    pol.model_dump(exclude={"cypher"}),
                )

    def set_policy_enabled(self, policy_id: str, enabled: bool) -> None:
        """Toggle a policy's enabled flag in the live Relate store."""
        self.execute(
            "MATCH (p:Policy {id: $id}) SET p.enabled = $enabled",
            {"id": policy_id, "enabled": enabled},
        )

    def stats(self) -> dict[str, Any]:
        """Return summary graph counts and latency metrics."""
        node_count = self.execute("MATCH (n) RETURN count(n) AS c")[0]["c"]
        edge_count = self.execute("MATCH ()-[r]->() RETURN count(r) AS c")[0]["c"]
        calls = self.execute(
            """
            MATCH (t:ToolCall)
            RETURN count(t) AS total_calls,
                   sum(CASE WHEN t.decision = 'BLOCKED' THEN 1 ELSE 0 END) AS blocked_calls,
                   avg(t.latency_ms) AS avg_latency_ms
            """
        )[0]
        return {
            "nodes": int(node_count),
            "edges": int(edge_count),
            "total_calls": int(calls["total_calls"] or 0),
            "blocked_calls": int(calls["blocked_calls"] or 0),
            "avg_latency_ms": round(float(calls["avg_latency_ms"] or 0.0), 3),
        }

    def close(self) -> None:
        """Flush and shut down the dedicated Relate actor thread."""
        if not self._closed:
            self._closed = True
            self._queue.put(None)
            self._thread.join(timeout=5.0)

    def __enter__(self) -> TripwireStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
