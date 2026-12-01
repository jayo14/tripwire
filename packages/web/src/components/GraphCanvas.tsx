import { useMemo } from 'react';
import {
  Background,
  Controls,
  MarkerType,
  ReactFlow,
  type Edge,
  type Node,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import dagre from '@dagrejs/dagre';
import type { GraphEdge, GraphNode, TimelineStep } from '../types/graph';

interface GraphCanvasProps {
  scenarioNodes: GraphNode[];
  scenarioEdges: GraphEdge[];
  steps: TimelineStep[];
  upToStep: number;
  liveVerdicts: Record<string, { decision: 'ALLOW' | 'BLOCKED'; policyId: string | null; latencyMs: number }>;
  onSelectNode: (node: GraphNode) => void;
  onSelectEdge: (edge: GraphEdge) => void;
}

const NODE_COLORS: Record<string, { bg: string; border: string; badge: string }> = {
  Session: { bg: '#111827', border: '#38bdf8', badge: 'text-sky-400' },
  Agent: { bg: '#18181b', border: '#a78bfa', badge: 'text-violet-400' },
  ToolCall: { bg: '#18181b', border: '#52525b', badge: 'text-zinc-300' },
  Policy: { bg: '#1f1215', border: '#f43f5e', badge: 'text-rose-400' },
};

function resourceStyle(sensitivity: unknown): { bg: string; border: string; text: string } {
  switch (sensitivity) {
    case 'secret':
      return { bg: '#2a0f14', border: '#f43f5e', text: '#fda4af' };
    case 'untrusted':
      return { bg: '#2c1810', border: '#fb923c', text: '#fdba74' };
    case 'redacted':
      return { bg: '#07241a', border: '#10b981', text: '#6ee7b7' };
    case 'external_sink':
    case 'privileged_sink':
      return { bg: '#271729', border: '#e879f9', text: '#f5d0fe' };
    default:
      return { bg: '#18181b', border: '#71717a', text: '#e4e4e7' };
  }
}

function layoutGraph(nodes: Node[], edges: Edge[]): Node[] {
  const g = new dagre.graphlib.Graph();
  g.setDefaultEdgeLabel(() => ({}));
  g.setGraph({ rankdir: 'LR', nodesep: 42, ranksep: 88 });

  nodes.forEach((n) => g.setNode(n.id, { width: 210, height: 68 }));
  edges.forEach((e) => g.setEdge(e.source, e.target));
  dagre.layout(g);

  return nodes.map((n) => {
    const pos = g.node(n.id);
    return {
      ...n,
      position: { x: pos.x - 105, y: pos.y - 34 },
    };
  });
}

export function GraphCanvas({
  scenarioNodes,
  scenarioEdges,
  steps,
  upToStep,
  liveVerdicts,
  onSelectNode,
  onSelectEdge,
}: GraphCanvasProps) {
  const { rfNodes, rfEdges } = useMemo(() => {
    const activeCallIds = new Set(steps.filter((s) => s.seq <= upToStep).map((s) => s.call_id));

    // Filter edges up to `upToStep` and inject live BLOCKED_BY edges from WASM evaluation
    const visibleEdges = scenarioEdges.filter((e) => {
      if (e.type === 'BLOCKED_BY') return false;
      const fromFuture = e.from_id.includes('_call_') && !activeCallIds.has(e.from_id);
      const toFuture = e.to_id.includes('_call_') && !activeCallIds.has(e.to_id);
      if (fromFuture || toFuture) return false;
      if (e.type === 'DERIVED_FROM') {
        const via = String(e.properties?.via_call_id ?? '');
        if (via && !activeCallIds.has(via)) return false;
      }
      return true;
    });

    // Add live BLOCKED_BY edges from liveVerdicts
    const liveBlockedEdges: GraphEdge[] = [];
    for (const [callId, v] of Object.entries(liveVerdicts)) {
      if (v.decision === 'BLOCKED' && v.policyId && activeCallIds.has(callId)) {
        liveBlockedEdges.push({
          id: `${callId}__BLOCKED_BY__${v.policyId}`,
          type: 'BLOCKED_BY',
          from_id: callId,
          to_id: v.policyId,
          properties: { live_wasm: true, latency_ms: v.latencyMs },
        });
      }
    }

    const allEdges = [...visibleEdges, ...liveBlockedEdges];
    const connectedIds = new Set<string>();
    allEdges.forEach((e) => {
      connectedIds.add(e.from_id);
      connectedIds.add(e.to_id);
    });

    const visibleNodes = scenarioNodes.filter((n) => {
      if (n.label === 'ToolCall') return activeCallIds.has(n.id);
      if (n.label === 'Policy') return connectedIds.has(n.id);
      return connectedIds.has(n.id) || n.label === 'Session';
    });

    const nodes: Node[] = visibleNodes.map((n) => {
      const verdict = n.label === 'ToolCall' ? liveVerdicts[n.id] : undefined;
      const isBlocked = verdict?.decision === 'BLOCKED';
      const isRedacted = n.label === 'Resource' && n.properties.sensitivity === 'redacted';

      let bg = NODE_COLORS[n.label]?.bg ?? '#18181b';
      let border = NODE_COLORS[n.label]?.border ?? '#52525b';
      let textColor = '#f4f4f5';

      if (n.label === 'Resource') {
        const st = resourceStyle(n.properties.sensitivity);
        bg = st.bg;
        border = st.border;
        textColor = st.text;
      } else if (n.label === 'ToolCall') {
        border = isBlocked ? '#f43f5e' : '#10b981';
        bg = isBlocked ? '#260d14' : '#091f17';
      }

      const primaryText =
        n.label === 'Resource'
          ? String(n.properties.uri ?? n.id)
          : n.label === 'ToolCall'
          ? `#${n.properties.seq} ${n.properties.tool}`
          : n.label === 'Agent'
          ? String(n.properties.name ?? n.id)
          : n.label === 'Policy'
          ? `${n.id} · ${n.properties.name ?? ''}`
          : String(n.properties.scenario ?? n.id);

      const subText =
        n.label === 'Resource'
          ? `[${n.properties.sensitivity}]`
          : n.label === 'ToolCall'
          ? `${verdict?.decision ?? n.properties.decision} · ${verdict?.latencyMs ?? n.properties.latency_ms}ms`
          : n.label === 'Agent'
          ? `priv=${n.properties.privilege_level}`
          : n.label;

      return {
        id: n.id,
        position: { x: 0, y: 0 },
        data: {
          raw: n,
          label: (
            <div className="text-left leading-tight">
              <div className="flex items-center justify-between gap-1 text-[10px] uppercase tracking-wider opacity-75 font-mono">
                <span>{n.label}</span>
                {isBlocked && <span className="text-rose-400 font-bold">BLOCKED</span>}
                {isRedacted && <span className="text-emerald-400 font-bold">CLEAN</span>}
              </div>
              <div className="mt-1 truncate text-xs font-semibold font-mono" title={primaryText}>
                {primaryText}
              </div>
              <div className="mt-0.5 truncate text-[10px] opacity-75 font-mono">{subText}</div>
            </div>
          ),
        },
        style: {
          width: 210,
          background: bg,
          color: textColor,
          border: `1.5px solid ${border}`,
          borderRadius: '6px',
          padding: '8px 10px',
          boxShadow: isBlocked
            ? '0 0 18px rgba(244, 63, 94, 0.38)'
            : isRedacted
            ? '0 0 14px rgba(16, 185, 129, 0.28)'
            : 'none',
        },
      };
    });

    const edges: Edge[] = allEdges.map((e) => {
      const isTaint = e.type === 'DERIVED_FROM' || e.type === 'BLOCKED_BY' || e.type === 'SENDS_TO';
      const isDelegation = e.type === 'DELEGATED_TO';
      const isBlockedEdge = e.type === 'BLOCKED_BY';
      const color = isBlockedEdge
        ? '#f43f5e'
        : e.type === 'DERIVED_FROM'
        ? '#fb7185'
        : isDelegation
        ? '#a78bfa'
        : e.type === 'WRITES'
        ? '#34d399'
        : '#52525b';

      return {
        id: e.id,
        source: e.from_id,
        target: e.to_id,
        label: e.type,
        animated: isTaint || isDelegation,
        data: { raw: e },
        labelStyle: { fill: '#a1a1aa', fontSize: 10, fontFamily: 'monospace' },
        labelBgStyle: { fill: '#09090b', fillOpacity: 0.85 },
        style: { stroke: color, strokeWidth: isBlockedEdge || e.type === 'DERIVED_FROM' ? 2.2 : 1.3 },
        markerEnd: { type: MarkerType.ArrowClosed, color },
      };
    });

    return {
      rfNodes: layoutGraph(nodes, edges),
      rfEdges: edges,
    };
  }, [scenarioNodes, scenarioEdges, steps, upToStep, liveVerdicts]);

  return (
    <div className="h-full w-full bg-[#09090b]">
      <ReactFlow
        nodes={rfNodes}
        edges={rfEdges}
        fitView
        fitViewOptions={{ padding: 0.2 }}
        onNodeClick={(_, node) => {
          const raw = (node.data as { raw?: GraphNode })?.raw;
          if (raw) onSelectNode(raw);
        }}
        onEdgeClick={(_, edge) => {
          const raw = (edge.data as { raw?: GraphEdge })?.raw;
          if (raw) onSelectEdge(raw);
        }}
      >
        <Background color="#27272a" gap={20} size={1} />
        <Controls className="!bg-zinc-900 !border-zinc-800 !text-zinc-200" />
      </ReactFlow>
    </div>
  );
}
