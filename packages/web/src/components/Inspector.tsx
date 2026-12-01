import { X } from 'lucide-react';
import type { GraphEdge, GraphNode } from '../types/graph';

interface InspectorProps {
  selectedNode: GraphNode | null;
  selectedEdge: GraphEdge | null;
  onClose: () => void;
}

export function Inspector({ selectedNode, selectedEdge, onClose }: InspectorProps) {
  if (!selectedNode && !selectedEdge) return null;

  const title = selectedNode
    ? `${selectedNode.label}: ${selectedNode.id}`
    : `Edge: ${selectedEdge!.type}`;

  const payload = selectedNode ? selectedNode.properties : selectedEdge;

  return (
    <div className="flex flex-col border-l border-zinc-800 bg-zinc-950 w-80 shrink-0">
      <div className="flex items-center justify-between border-b border-zinc-800 px-3 py-2.5">
        <span className="truncate font-mono text-xs font-semibold text-zinc-200">{title}</span>
        <button onClick={onClose} className="text-zinc-400 hover:text-zinc-100">
          <X className="h-4 w-4" />
        </button>
      </div>
      <div className="flex-1 overflow-auto p-3">
        <pre className="whitespace-pre-wrap break-all rounded border border-zinc-800 bg-zinc-900/70 p-2.5 font-mono text-[11px] leading-relaxed text-zinc-300">
          {JSON.stringify(payload, null, 2)}
        </pre>
      </div>
    </div>
  );
}
