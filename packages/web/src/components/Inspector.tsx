import { Check, Copy, X } from 'lucide-react';
import { useState } from 'react';
import type { GraphEdge, GraphNode } from '../types/graph';

interface InspectorProps {
  selectedNode: GraphNode | null;
  selectedEdge: GraphEdge | null;
  onClose: () => void;
}

export function Inspector({ selectedNode, selectedEdge, onClose }: InspectorProps) {
  const [copied, setCopied] = useState(false);
  if (!selectedNode && !selectedEdge) return null;

  const title = selectedNode
    ? `${selectedNode.label}: ${selectedNode.id}`
    : `Edge: ${selectedEdge!.type}`;

  const payload = selectedNode ? selectedNode.properties : selectedEdge;
  const jsonText = JSON.stringify(payload, null, 2);

  const handleCopy = async () => {
    await navigator.clipboard.writeText(jsonText);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1200);
  };

  return (
    <div className="flex flex-col border-l border-zinc-800 bg-zinc-950 w-80 shrink-0">
      <div className="flex items-center justify-between border-b border-zinc-800 px-3 py-2.5 gap-2">
        <span className="truncate font-mono text-xs font-semibold text-zinc-200">{title}</span>
        <div className="flex items-center gap-1.5 shrink-0">
          <button
            onClick={handleCopy}
            className="rounded border border-zinc-800 bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] text-zinc-300 hover:border-zinc-700 hover:text-white flex items-center gap-1"
            title="Copy JSON"
          >
            {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
            {copied ? 'Copied' : 'JSON'}
          </button>
          <button onClick={onClose} className="text-zinc-400 hover:text-zinc-100">
            <X className="h-4 w-4" />
          </button>
        </div>
      </div>
      <div className="flex-1 overflow-auto p-3">
        <pre className="whitespace-pre-wrap break-all rounded border border-zinc-800 bg-zinc-900/70 p-2.5 font-mono text-[11px] leading-relaxed text-zinc-300">
          {jsonText}
        </pre>
      </div>
    </div>
  );
}
