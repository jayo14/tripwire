export interface GraphNode {
  id: string;
  label: 'Session' | 'Agent' | 'ToolCall' | 'Resource' | 'Policy' | string;
  properties: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  type: string;
  from_id: string;
  to_id: string;
  properties: Record<string, unknown>;
}

export interface TimelineStep {
  seq: number;
  call_id: string;
  tool: string;
  args_summary: string;
  decision: 'ALLOW' | 'BLOCKED' | string;
  latency_ms: number;
  blocked_by: string | null;
  hop_count: number | null;
  lineage: string | null;
  explanation: string | null;
}

export interface ScenarioBundle {
  session_id: string;
  title: string;
  workspace: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  steps: TimelineStep[];
}

export interface PolicyDef {
  id: string;
  name: string;
  severity: string;
  description: string;
  enabled: boolean;
  cypher: string;
}

export interface WasmBundle {
  metadata: {
    generated_at: string;
    source_store: string;
    stats: {
      nodes: number;
      edges: number;
      total_calls: number;
      blocked_calls: number;
      avg_latency_ms: number;
    };
  };
  policies: PolicyDef[];
  scenarios: ScenarioBundle[];
}

export interface CypherWireResult {
  columns: string[];
  rows: Array<Record<string, unknown>>;
  stats?: Record<string, number>;
  error: string | null;
  elapsedMs: number;
}
