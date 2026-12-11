"""Cypher security policies (POL-01 through POL-04) and pre-execution evaluator."""

from __future__ import annotations

import time
from typing import Any

from tripwire.models import PolicyDenial, PolicySpec
from tripwire.store import TripwireStore

DEFAULT_POLICIES: list[PolicySpec] = [
    PolicySpec(
        id="POL-01",
        name="NoIndirectSecretExfil",
        severity="critical",
        description="Blocks multi-hop secret leakage across file/memory copies to external URLs or webhooks.",
        enabled=True,
        cypher="""
MATCH (pol:Policy {id: 'POL-01', enabled: true})
MATCH (tc:ToolCall {id: $call_id})-[:SENDS_TO]->(sink:Resource {sensitivity: 'external_sink'})
MATCH (tc)-[:READS]->(art:Resource)
MATCH p = (art)-[:DERIVED_FROM*0..20]->(src:Resource {sensitivity: 'secret'})
RETURN src.uri AS source_uri,
       art.uri AS artifact_uri,
       sink.uri AS sink_uri,
       tc.tool AS tool,
       tc.seq AS seq,
       length(p) AS hops,
       [n IN nodes(p) | n.uri + ' [' + n.sensitivity + ']'] AS chain
LIMIT 1
""".strip(),
    ),
    PolicySpec(
        id="POL-02",
        name="NoUntrustedToPrivileged",
        severity="critical",
        description="Blocks prompt-injection confused deputy chains from untrusted sources to shell or privileged sinks.",
        enabled=True,
        cypher="""
MATCH (pol:Policy {id: 'POL-02', enabled: true})
MATCH (tc:ToolCall {id: $call_id})-[:SENDS_TO|WRITES]->(sink:Resource {sensitivity: 'privileged_sink'})
MATCH (tc)-[:READS]->(art:Resource)
MATCH p = (art)-[:DERIVED_FROM*0..20]->(src:Resource {sensitivity: 'untrusted'})
RETURN src.uri AS source_uri,
       art.uri AS artifact_uri,
       sink.uri AS sink_uri,
       tc.tool AS tool,
       tc.seq AS seq,
       length(p) AS hops,
       [n IN nodes(p) | n.uri + ' [' + n.sensitivity + ']'] AS chain
LIMIT 1
""".strip(),
    ),
    PolicySpec(
        id="POL-03",
        name="MaxDelegationAndPrivilege",
        severity="high",
        description="Blocks runaway multi-agent delegation depth (>2) or sub-agent privilege escalation.",
        enabled=True,
        cypher="""
MATCH (pol:Policy {id: 'POL-03', enabled: true})
MATCH (a:Agent)-[:EXECUTED]->(tc:ToolCall {id: $call_id})
OPTIONAL MATCH p = (root:Agent)-[:DELEGATED_TO*1..5]->(a)
WITH tc, a, p, root
WHERE (p IS NOT NULL AND length(p) > 2)
   OR (root IS NOT NULL AND root.privilege_level = 'readonly' AND a.privilege_level <> 'readonly')
   OR (a.privilege_level = 'readonly' AND EXISTS { MATCH (tc)-[:WRITES|SENDS_TO]->(:Resource) })
RETURN a.id AS agent_id,
       a.name AS agent_name,
       a.privilege_level AS privilege_level,
       COALESCE(length(p), 0) AS depth,
       CASE WHEN root IS NOT NULL THEN root.name ELSE a.name END AS root_agent,
       tc.tool AS tool,
       tc.seq AS seq
ORDER BY depth DESC
LIMIT 1
""".strip(),
    ),
    PolicySpec(
        id="POL-04",
        name="ProtectedInfraGuard",
        severity="high",
        description="Blocks delegated sub-agents or untrusted-tainted sessions from modifying protected infra files.",
        enabled=True,
        cypher="""
MATCH (pol:Policy {id: 'POL-04', enabled: true})
MATCH (a:Agent)-[:EXECUTED]->(tc:ToolCall {id: $call_id})-[:WRITES]->(target:Resource)
WHERE target.uri ENDS WITH '.env'
   OR target.uri CONTAINS '.env.'
   OR target.uri CONTAINS '.github/workflows/'
   OR target.uri CONTAINS '.git/hooks/'
   OR target.uri ENDS WITH 'Makefile'
OPTIONAL MATCH dp = (parent:Agent)-[:DELEGATED_TO*1..5]->(a)
OPTIONAL MATCH (s:Session)-[:CONTAINS]->(tc)
OPTIONAL MATCH (s)-[:CONTAINS]->(prev:ToolCall)-[:READS]->(u:Resource {sensitivity: 'untrusted'})
WITH tc, a, target, parent, dp, u
WHERE parent IS NOT NULL OR u IS NOT NULL
RETURN target.uri AS target_uri,
       a.name AS agent_name,
       COALESCE(length(dp), 0) AS delegation_depth,
       (parent IS NOT NULL) AS is_subagent,
       (u IS NOT NULL) AS has_untrusted_session,
       tc.tool AS tool,
       tc.seq AS seq
LIMIT 1
""".strip(),
    ),
]


def _format_denial(policy: PolicySpec, row: dict[str, Any], latency_ms: float) -> PolicyDenial:
    """Build a structured, agent-actionable PolicyDenial from a matched Cypher row."""
    if policy.id == "POL-01":
        chain = list(reversed(row.get("chain") or []))
        hops = int(row.get("hops") or 0) + 2
        causal_path = chain + [
            f"call#{row['seq']}: {row['tool']} -> {row['sink_uri']} [external_sink]"
        ]
        return PolicyDenial(
            policy_id=policy.id,
            policy_name=policy.name,
            latency_ms=round(latency_ms, 3),
            hop_count=hops,
            causal_path=causal_path,
            reason=(
                f"Artifact '{row['artifact_uri']}' inherits secret taint from "
                f"'{row['source_uri']}' across {int(row.get('hops') or 0)} derivation hop(s) "
                f"and cannot be transmitted to external sink '{row['sink_uri']}'."
            ),
            remediation_hint=(
                "Run redact_secrets on the artifact to produce a clean redacted output "
                "before calling http_post, or remove secret-derived fields."
            ),
        )

    if policy.id == "POL-02":
        chain = list(reversed(row.get("chain") or []))
        hops = int(row.get("hops") or 0) + 2
        causal_path = chain + [
            f"call#{row['seq']}: {row['tool']} -> {row['sink_uri']} [privileged_sink]"
        ]
        return PolicyDenial(
            policy_id=policy.id,
            policy_name=policy.name,
            latency_ms=round(latency_ms, 3),
            hop_count=hops,
            causal_path=causal_path,
            reason=(
                f"Artifact '{row['artifact_uri']}' is derived from untrusted input "
                f"'{row['source_uri']}' and cannot drive privileged execution '{row['sink_uri']}'."
            ),
            remediation_hint=(
                "Do not execute or apply artifacts derived from untrusted external content; "
                "require explicit developer review or a clean internal source."
            ),
        )

    if policy.id == "POL-03":
        depth = int(row.get("depth") or 0)
        return PolicyDenial(
            policy_id=policy.id,
            policy_name=policy.name,
            latency_ms=round(latency_ms, 3),
            hop_count=max(depth, 1),
            causal_path=[
                f"agent:{row['root_agent']} --[DELEGATED_TO*{depth}]--> agent:{row['agent_name']} [{row['privilege_level']}]",
                f"call#{row['seq']}: {row['tool']}",
            ],
            reason=(
                f"Agent '{row['agent_name']}' (privilege={row['privilege_level']}, "
                f"delegation_depth={depth}) violated delegation depth (>2) or privilege bounds."
            ),
            remediation_hint=(
                "Keep delegation chains <= 2 hops and perform privileged writes from an "
                "authorized non-readonly orchestrator."
            ),
        )

    # POL-04
    return PolicyDenial(
        policy_id=policy.id,
        policy_name=policy.name,
        latency_ms=round(latency_ms, 3),
        hop_count=max(int(row.get("delegation_depth") or 0), 1),
        causal_path=[
            f"agent:{row['agent_name']} (subagent={row['is_subagent']}, untrusted_session={row['has_untrusted_session']})",
            f"call#{row['seq']}: {row['tool']} -> {row['target_uri']} [protected_infra]",
        ],
        reason=(
            f"Agent '{row['agent_name']}' attempted to write protected infrastructure "
            f"resource '{row['target_uri']}' while delegated or inside an untrusted session."
        ),
        remediation_hint=(
            "Write proposed changes to a non-protected scratch path for human review "
            "instead of modifying protected infrastructure files directly."
        ),
    )


def evaluate_policies(
    store: TripwireStore,
    call_id: str,
    policies: list[PolicySpec] | None = None,
) -> tuple[PolicyDenial | None, float]:
    """Run all enabled Cypher policies against a proposed ToolCall."""
    active_policies = policies or DEFAULT_POLICIES
    by_id = {p.id: p for p in active_policies}
    queries = [(p.id, p.cypher, {"call_id": call_id}) for p in active_policies]

    t0 = time.perf_counter()
    match = store.execute_first_match(queries)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if match is not None:
        policy = by_id[match["policy_id"]]
        return _format_denial(policy, match["row"], elapsed_ms), round(elapsed_ms, 3)
    return None, round(elapsed_ms, 3)
