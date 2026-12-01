import init, { RelateDb } from '@relate/relate-wasm';
import wasmUrl from '@relate/relate-wasm/relate_bg.wasm?url';
import type { CypherWireResult, PolicyDef, ScenarioBundle } from '../types/graph';

let initialized = false;
let dbInstance: RelateDb | null = null;

export async function getRelateDb(): Promise<RelateDb> {
  if (!initialized) {
    await init({ module_or_path: wasmUrl });
    initialized = true;
  }
  if (!dbInstance) {
    dbInstance = new RelateDb();
  }
  return dbInstance;
}

export function executeCypher(db: RelateDb, query: string, params?: Record<string, unknown> | null): CypherWireResult {
  const t0 = performance.now();
  const wireJson = db.execute(query, params ? JSON.stringify(params) : null);
  const elapsedMs = Number((performance.now() - t0).toFixed(3));
  const parsed = JSON.parse(wireJson) as Omit<CypherWireResult, 'elapsedMs'>;
  return { ...parsed, elapsedMs };
}

function sanitizeProps(props: Record<string, unknown>): Record<string, unknown> {
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(props)) {
    if (v !== undefined && v !== null) {
      clean[k] = v;
    }
  }
  return clean;
}

export async function loadScenarioIntoWasm(
  scenario: ScenarioBundle,
  policies: PolicyDef[],
  enabledPolicyIds: Set<string>,
  upToStep: number
): Promise<{ db: RelateDb; loadMs: number; liveVerdicts: Record<string, { decision: 'ALLOW' | 'BLOCKED'; policyId: string | null; latencyMs: number }> }> {
  const db = await getRelateDb();
  db.reset();

  const t0 = performance.now();

  // 1. Seed Policy nodes with live toggle state
  for (const pol of policies) {
    executeCypher(
      db,
      'CREATE (:Policy {id: $id, name: $name, severity: $severity, description: $description, enabled: $enabled})',
      {
        id: pol.id,
        name: pol.name,
        severity: pol.severity,
        description: pol.description,
        enabled: enabledPolicyIds.has(pol.id),
      }
    );
  }

  // Filter ToolCalls up to `upToStep`
  const activeCallIds = new Set(
    scenario.steps.filter((s) => s.seq <= upToStep).map((s) => s.call_id)
  );

  // 2. Create scenario nodes (excluding Policy nodes already seeded, and future ToolCalls)
  for (const node of scenario.nodes) {
    if (node.label === 'Policy') continue;
    if (node.label === 'ToolCall' && !activeCallIds.has(node.id)) continue;
    const safeLabel = node.label.replace(/[^A-Za-z0-9_]/g, '');
    executeCypher(db, `CREATE (n:${safeLabel} $props)`, {
      props: sanitizeProps({ id: node.id, ...node.properties }),
    });
  }

  // 3. Create scenario edges (excluding future ToolCall edges & BLOCKED_BY which we re-evaluate live)
  for (const edge of scenario.edges) {
    if (edge.type === 'BLOCKED_BY') continue;
    const touchesFutureCall =
      (edge.from_id.includes('_call_') && !activeCallIds.has(edge.from_id)) ||
      (edge.to_id.includes('_call_') && !activeCallIds.has(edge.to_id));
    if (touchesFutureCall) continue;

    // Only create DERIVED_FROM if via_call_id is in activeCallIds
    if (edge.type === 'DERIVED_FROM') {
      const via = String(edge.properties?.via_call_id ?? '');
      if (via && !activeCallIds.has(via)) continue;
    }

    const safeType = edge.type.replace(/[^A-Za-z0-9_]/g, '');
    executeCypher(
      db,
      `MATCH (a {id: $from_id}), (b {id: $to_id}) CREATE (a)-[r:${safeType} $props]->(b)`,
      {
        from_id: edge.from_id,
        to_id: edge.to_id,
        props: sanitizeProps(edge.properties),
      }
    );
  }

  // 4. Live-evaluate all active ToolCalls against the enabled Cypher policies in WASM!
  const liveVerdicts: Record<string, { decision: 'ALLOW' | 'BLOCKED'; policyId: string | null; latencyMs: number }> = {};
  for (const step of scenario.steps) {
    if (step.seq > upToStep) continue;
    let matchedPolicy: string | null = null;
    const evalStart = performance.now();
    for (const pol of policies) {
      if (!enabledPolicyIds.has(pol.id)) continue;
      const res = executeCypher(db, pol.cypher, { call_id: step.call_id });
      if (!res.error && res.rows.length > 0) {
        matchedPolicy = pol.id;
        executeCypher(
          db,
          `MATCH (tc:ToolCall {id: $call_id}), (pol:Policy {id: $pol_id})
           SET tc.decision = 'BLOCKED'
           CREATE (tc)-[:BLOCKED_BY {hop_count: $hops, lineage: $lineage, explanation: $explanation}]->(pol)`,
          {
            call_id: step.call_id,
            pol_id: pol.id,
            hops: step.hop_count ?? 2,
            lineage: step.lineage ?? '',
            explanation: step.explanation ?? pol.description,
          }
        );
        break;
      }
    }
    const evalMs = Number((performance.now() - evalStart).toFixed(3));
    if (!matchedPolicy) {
      executeCypher(db, `MATCH (tc:ToolCall {id: $call_id}) SET tc.decision = 'ALLOW'`, {
        call_id: step.call_id,
      });
    }
    liveVerdicts[step.call_id] = {
      decision: matchedPolicy ? 'BLOCKED' : 'ALLOW',
      policyId: matchedPolicy,
      latencyMs: evalMs,
    };
  }

  const loadMs = Number((performance.now() - t0).toFixed(2));
  return { db, loadMs, liveVerdicts };
}
