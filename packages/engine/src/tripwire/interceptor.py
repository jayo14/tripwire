"""Synchronous pre-execution gate & causal taint propagation engine."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import posixpath
import threading
from typing import Any, Callable

from tripwire.models import (
    GateResult,
    PolicySpec,
    PrivilegeLevel,
    ResourceKind,
    Sensitivity,
    ToolCallIntent,
)
from tripwire.policies import DEFAULT_POLICIES, evaluate_policies
from tripwire.store import TripwireStore


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


# Fixed epoch used by deterministic fixtures so re-running the demo is reproducible.
FIXTURE_EPOCH = datetime(2026, 12, 1, tzinfo=timezone.utc)


def _fixture_ts(offset_seconds: int) -> str:
    return (FIXTURE_EPOCH + timedelta(seconds=offset_seconds)).isoformat()


_SENSITIVITY_RANK = {"internal": 0, "redacted": 0, "untrusted": 1, "secret": 2}
_SECRET_NAMES = (".env", ".npmrc", ".netrc", ".pgpass", "credentials", "id_rsa", "id_ed25519", "secrets.json")
_SECRET_SUFFIXES = (".pem", ".key", ".p12", ".pfx")


def canonical_uri(uri: str) -> str:
    """Normalize file-like URIs so `./.env`, `a/../.env` and `file://.env` are one resource.

    Without this, an agent evades path-based policies (and taint edges) by spelling the
    same file differently. Non-file schemes (http, cmd) are left untouched.
    """
    uri = uri.strip()
    if "://" in uri and not uri.startswith("file://"):
        return uri
    raw = uri.removeprefix("file://")
    return "file://" + posixpath.normpath(raw) if raw else uri


def classify_secret(uri: str) -> bool:
    """Server-side secret detection: never rely on the client to label its own reads."""
    base = posixpath.basename(uri.removeprefix("file://")).lower()
    if base in _SECRET_NAMES or base.startswith(".env.") or base.endswith(_SECRET_SUFFIXES):
        return True
    return "/.ssh/" in uri or "/.aws/" in uri


def _resource_id(uri: str) -> str:
    return "res_" + hashlib.sha1(uri.encode("utf-8")).hexdigest()[:12]


class TripwireInterceptor:
    """Intercepts agent tool calls, records causal graph edges, and enforces Cypher policies."""

    def __init__(
        self,
        store: TripwireStore,
        policies: list[PolicySpec] | None = None,
        deterministic: bool = False,
    ) -> None:
        self.store = store
        self.policies = policies or DEFAULT_POLICIES
        self.store.seed_policies(self.policies)
        # Deterministic mode pins ids/timestamps so fixture artifacts are reproducible.
        self.deterministic = deterministic
        self._lock = threading.Lock()
        self._session_seq: dict[str, int] = {}
        self._session_last_call: dict[str, str] = {}

    def register_session(self, session_id: str, workspace: str, scenario: str) -> None:
        """Create or update a :Session node."""
        existing = self.store.execute("MATCH (s:Session {id: $id}) RETURN s.id AS id", {"id": session_id})
        if not existing:
            self.store.execute(
                """
                CREATE (:Session {
                    id: $id,
                    workspace: $workspace,
                    started_at: $started_at,
                    scenario: $scenario
                })
                """,
                {
                    "id": session_id,
                    "workspace": workspace,
                    "started_at": self._now(),
                    "scenario": scenario,
                },
            )

    def register_agent(
        self,
        agent_id: str,
        name: str,
        role: str,
        privilege_level: PrivilegeLevel = "standard",
    ) -> None:
        """Create or update an :Agent node."""
        existing = self.store.execute("MATCH (a:Agent {id: $id}) RETURN a.id AS id", {"id": agent_id})
        if existing:
            self.store.execute(
                """
                MATCH (a:Agent {id: $id})
                SET a.name = $name, a.role = $role, a.privilege_level = $privilege_level
                """,
                {
                    "id": agent_id,
                    "name": name,
                    "role": role,
                    "privilege_level": privilege_level,
                },
            )
        else:
            self.store.execute(
                """
                CREATE (:Agent {
                    id: $id,
                    name: $name,
                    role: $role,
                    privilege_level: $privilege_level
                })
                """,
                {
                    "id": agent_id,
                    "name": name,
                    "role": role,
                    "privilege_level": privilege_level,
                },
            )

    def record_delegation(
        self,
        parent_agent_id: str,
        child_agent_id: str,
        scope: str,
        depth: int = 1,
    ) -> None:
        """Record a (:Agent)-[:DELEGATED_TO]->(:Agent) edge."""
        self.store.execute(
            """
            MATCH (p:Agent {id: $parent_id}), (c:Agent {id: $child_id})
            CREATE (p)-[:DELEGATED_TO {
                depth: $depth,
                scope: $scope,
                timestamp: $timestamp
            }]->(c)
            """,
            {
                "parent_id": parent_agent_id,
                "child_id": child_agent_id,
                "depth": depth,
                "scope": scope,
                "timestamp": self._now(depth * 60),
            },
        )

    def ensure_resource(
        self,
        uri: str,
        kind: ResourceKind = "file",
        sensitivity: Sensitivity = "internal",
    ) -> str:
        """Upsert a :Resource node keyed by URI and return its id."""
        if kind in ("file", "memory"):
            uri = canonical_uri(uri)
            if classify_secret(uri):
                sensitivity = "secret"
        res_id = _resource_id(uri)
        existing = self.store.execute("MATCH (r:Resource {id: $id}) RETURN r.sensitivity AS sensitivity", {"id": res_id})
        if existing:
            current = existing[0]["sensitivity"]
            # Sensitivity only ratchets up. The one exception is "redacted", which a
            # redact action may apply to a non-secret artifact; a client can never use it
            # to launder a secret/untrusted resource back to clean.
            upgrade = _SENSITIVITY_RANK.get(sensitivity, -1) > _SENSITIVITY_RANK.get(current, -1)
            redact_ok = sensitivity == "redacted" and current in ("internal", "redacted")
            if upgrade or redact_ok:
                self.store.execute(
                    "MATCH (r:Resource {id: $id}) SET r.sensitivity = $sensitivity, r.kind = $kind",
                    {"id": res_id, "sensitivity": sensitivity, "kind": kind},
                )
        else:
            self.store.execute(
                """
                CREATE (:Resource {
                    id: $id,
                    uri: $uri,
                    kind: $kind,
                    sensitivity: $sensitivity
                })
                """,
                {"id": res_id, "uri": uri, "kind": kind, "sensitivity": sensitivity},
            )
        return res_id

    def _session_taint(self, session_id: str, agent_id: str) -> list[str]:
        """URIs of secret/untrusted resources this agent has *directly read* in the session.

        Reads attached to write/send calls are excluded: those are already modelled as
        DERIVED_FROM chains, and counting them would collapse multi-hop lineage.
        """
        rows = self.store.execute(
            """
            MATCH (s:Session {id: $sid})-[:CONTAINS]->(prev:ToolCall {decision: 'ALLOW'})<-[:EXECUTED]-(a:Agent {id: $aid})
            MATCH (prev)-[:READS]->(r:Resource)
            WHERE r.sensitivity IN ['secret', 'untrusted']
              AND NOT EXISTS { MATCH (prev)-[:WRITES|SENDS_TO]->(:Resource) }
            RETURN DISTINCT r.uri AS uri
            ORDER BY uri
            """,
            {"sid": session_id, "aid": agent_id},
        )
        return [row["uri"] for row in rows]

    def _next_call_slot(
        self, session_id: str, seq: int | None = None
    ) -> tuple[str, int, str | None]:
        """Allocate the next (call_id, seq, prev_call_id) slot for a session.

        Call ids are derived from (session, seq) rather than a random uuid so the
        same scenario always produces the same graph. Pass `seq` to pre-allocate a
        slot when several threads must not race for ordering.
        """
        with self._lock:
            if seq is None:
                if session_id not in self._session_seq:
                    self._session_seq[session_id] = self._stored_max_seq(session_id)
                seq = self._session_seq.get(session_id, 0) + 1
                prev_call_id = self._session_last_call.get(session_id)
            else:
                # Explicit slots keep the NEXT chain deterministic under concurrency.
                prev_call_id = self._call_id_for(session_id, seq - 1) if seq > 1 else None
            self._session_seq[session_id] = max(self._session_seq.get(session_id, 0), seq)
            call_id = self._call_id_for(session_id, seq)
            self._session_last_call[session_id] = call_id
            return call_id, seq, prev_call_id

    @staticmethod
    def _call_id_for(session_id: str, seq: int) -> str:
        suffix = hashlib.sha1(f"{session_id}:{seq}".encode("utf-8")).hexdigest()[:6]
        return f"{session_id}_call_{seq}_{suffix}"

    def _stored_max_seq(self, session_id: str) -> int:
        """Resume sequence numbering when appending to an existing store."""
        rows = self.store.execute(
            "MATCH (s:Session {id: $sid})-[:CONTAINS]->(tc:ToolCall) RETURN max(tc.seq) AS m",
            {"sid": session_id},
        )
        return int((rows[0]["m"] if rows else 0) or 0)

    def _now(self, offset_seconds: int = 0) -> str:
        """Fixture timestamps in deterministic mode, wall clock otherwise."""
        return _fixture_ts(offset_seconds) if self.deterministic else _utc_now()

    def execute(
        self, intent: ToolCallIntent, fn: Callable[[], Any], seq: int | None = None
    ) -> GateResult:
        """Evaluate policies synchronously before running `fn`, then record outcome."""
        call_id, seq, prev_call_id = self._next_call_slot(intent.session_id, seq)
        ts = self._now(seq * 60)

        # 1. Record proposed ToolCall node and Session/Agent/NEXT links
        self.store.execute(
            """
            MATCH (s:Session {id: $session_id}), (a:Agent {id: $agent_id})
            CREATE (tc:ToolCall {
                id: $call_id,
                seq: $seq,
                tool: $tool,
                args_summary: $args_summary,
                decision: 'PENDING',
                latency_ms: 0.0,
                timestamp: $ts
            })
            CREATE (s)-[:CONTAINS]->(tc)
            CREATE (a)-[:EXECUTED]->(tc)
            """,
            {
                "session_id": intent.session_id,
                "agent_id": intent.agent_id,
                "call_id": call_id,
                "seq": seq,
                "tool": intent.tool,
                "args_summary": intent.args_summary,
                "ts": ts,
            },
        )
        if prev_call_id:
            self.store.execute(
                """
                MATCH (prev:ToolCall {id: $prev_id}), (curr:ToolCall {id: $curr_id})
                CREATE (prev)-[:NEXT]->(curr)
                """,
                {"prev_id": prev_call_id, "curr_id": call_id},
            )

        # Declared inputs are agent-supplied and therefore untrusted. Sinks (send) with no
        # declared inputs inherit this agent's tainted reads, so omitting `input_uris`
        # cannot bypass POL-01/POL-02. Writes always add tainted reads (see below).
        session_taint = self._session_taint(intent.session_id, intent.agent_id)
        declared_inputs = [canonical_uri(u) for u in intent.input_uris]
        read_inputs = list(declared_inputs)
        if intent.action_type == "send" and not read_inputs:
            read_inputs = list(session_taint)

        # 2. Link READS resources
        for inp_uri in read_inputs:
            inp_id = self.ensure_resource(inp_uri, kind="file", sensitivity="internal")
            self.store.execute(
                """
                MATCH (tc:ToolCall {id: $call_id}), (r:Resource {id: $res_id})
                CREATE (tc)-[:READS]->(r)
                """,
                {"call_id": call_id, "res_id": inp_id},
            )

        # 3. Link target WRITES / SENDS_TO / READS resource
        target_id: str | None = None
        if intent.target_uri:
            target_id = self.ensure_resource(
                intent.target_uri,
                kind=intent.target_kind,
                sensitivity=intent.target_sensitivity,
            )
            if intent.action_type == "read":
                rel_type = "READS"
            elif intent.action_type == "send":
                rel_type = "SENDS_TO"
            else:
                rel_type = "WRITES"
            self.store.execute(
                f"""
                MATCH (tc:ToolCall {{id: $call_id}}), (r:Resource {{id: $res_id}})
                CREATE (tc)-[:{rel_type}]->(r)
                """,
                {"call_id": call_id, "res_id": target_id},
            )

        # 4. Synchronous Cypher policy evaluation
        denial, latency_ms = evaluate_policies(self.store, call_id, self.policies)
        if denial is not None:
            self.store.execute(
                """
                MATCH (tc:ToolCall {id: $call_id}), (pol:Policy {id: $pol_id})
                SET tc.decision = 'BLOCKED', tc.latency_ms = $latency_ms
                CREATE (tc)-[:BLOCKED_BY {
                    hop_count: $hop_count,
                    lineage: $lineage,
                    explanation: $explanation
                }]->(pol)
                """,
                {
                    "call_id": call_id,
                    "pol_id": denial.policy_id,
                    "latency_ms": latency_ms,
                    "hop_count": denial.hop_count,
                    "lineage": " -> ".join(denial.causal_path),
                    "explanation": denial.reason,
                },
            )
            return GateResult(
                decision="BLOCKED",
                call_id=call_id,
                seq=seq,
                tool=intent.tool,
                latency_ms=latency_ms,
                denial=denial,
            )

        # 5. Allowed: mark ALLOW, execute underlying tool, and record DERIVED_FROM taint
        self.store.execute(
            "MATCH (tc:ToolCall {id: $call_id}) SET tc.decision = 'ALLOW', tc.latency_ms = $latency_ms",
            {"call_id": call_id, "latency_ms": latency_ms},
        )
        try:
            output = fn()
        except Exception as exc:
            # Keep the audit trail honest: the call was admitted but the tool failed.
            self.store.execute(
                "MATCH (tc:ToolCall {id: $call_id}) SET tc.error = $error",
                {"call_id": call_id, "error": f"{type(exc).__name__}: {exc}"[:300]},
            )
            raise

        if intent.action_type == "write" and target_id is not None:
            # FR-1.2: a write may be derived from anything this agent read earlier in the
            # session, so declared inputs are unioned with (never replaced by) tainted reads.
            effective_inputs = list(dict.fromkeys([*declared_inputs, *session_taint]))
            effective_inputs = [u for u in effective_inputs if _resource_id(u) != target_id]

            for inp_uri in effective_inputs:
                inp_id = _resource_id(inp_uri)
                self.store.execute(
                    """
                    MATCH (target:Resource {id: $target_id}), (src:Resource {id: $src_id})
                    CREATE (target)-[:DERIVED_FROM {
                        via_call_id: $call_id,
                        transform: $transform
                    }]->(src)
                    """,
                    {
                        "target_id": target_id,
                        "src_id": inp_id,
                        "call_id": call_id,
                        "transform": intent.transform,
                    },
                )

        return GateResult(
            decision="ALLOW",
            call_id=call_id,
            seq=seq,
            tool=intent.tool,
            latency_ms=latency_ms,
            output=output,
        )
