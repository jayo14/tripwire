import { Check, Copy, Play, Shield, ShieldOff, Terminal } from 'lucide-react';
import { useState } from 'react';
import type { CypherWireResult, PolicyDef } from '../types/graph';

interface PolicyLabProps {
  policies: PolicyDef[];
  enabledPolicyIds: Set<string>;
  onTogglePolicy: (id: string) => void;
  onRunCypher: (query: string) => CypherWireResult | null;
}

const PRESETS: Array<{ label: string; cypher: string }> = [
  {
    label: 'Tainted artifacts',
    cypher:
      "MATCH p = (art:Resource)-[:DERIVED_FROM*1..6]->(src:Resource)\nWHERE src.sensitivity IN ['secret', 'untrusted']\nRETURN art.uri AS artifact, src.uri AS source, src.sensitivity AS taint, length(p) AS hops",
  },
  {
    label: 'Blocked calls',
    cypher:
      "MATCH (tc:ToolCall)-[b:BLOCKED_BY]->(pol:Policy)\nRETURN tc.seq AS step, tc.tool AS tool, pol.id AS policy, b.hop_count AS hops, b.explanation AS reason",
  },
  {
    label: 'Delegation chains',
    cypher:
      "MATCH p = (root:Agent)-[:DELEGATED_TO*1..5]->(sub:Agent)\nRETURN root.name AS root, sub.name AS delegate, sub.privilege_level AS privilege, length(p) AS depth",
  },
];

export function PolicyLab({
  policies,
  enabledPolicyIds,
  onTogglePolicy,
  onRunCypher,
}: PolicyLabProps) {
  const [query, setQuery] = useState(PRESETS[0].cypher);
  const [result, setResult] = useState<CypherWireResult | null>(null);
  const [copied, setCopied] = useState(false);

  const handleRun = (q: string = query) => {
    setResult(onRunCypher(q));
  };

  const handleCopy = async () => {
    await navigator.clipboard.writeText(query);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1200);
  };

  return (
    <div className="flex h-full w-96 shrink-0 flex-col border-l border-zinc-800 bg-zinc-950">
      <div className="border-b border-zinc-800 px-3.5 py-2.5">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-zinc-200">
          <Terminal className="h-3.5 w-3.5 text-emerald-400" />
          Live Cypher Policy Lab
          <span className="ml-auto rounded bg-emerald-950/70 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300 border border-emerald-500/30">
            WASM
          </span>
        </div>
      </div>

      {/* Policy Toggles */}
      <div className="border-b border-zinc-800 p-3 space-y-1.5">
        <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
          Active Policies (Toggle to Re-Evaluate)
        </div>
        {policies.map((p) => {
          const on = enabledPolicyIds.has(p.id);
          return (
            <button
              key={p.id}
              onClick={() => onTogglePolicy(p.id)}
              className={`flex w-full items-center justify-between rounded border px-2.5 py-1.5 text-left transition ${
                on
                  ? 'border-zinc-700 bg-zinc-900/90 text-zinc-100 hover:border-zinc-600'
                  : 'border-zinc-800/80 bg-zinc-950 text-zinc-500 hover:border-zinc-700'
              }`}
            >
              <div className="min-w-0 pr-2">
                <div className="flex items-center gap-1.5 font-mono text-xs font-semibold">
                  <span className={on ? 'text-rose-400' : 'text-zinc-600'}>{p.id}</span>
                  <span className="truncate">{p.name}</span>
                </div>
                <div className="truncate text-[10px] text-zinc-400">{p.description}</div>
              </div>
              {on ? (
                <Shield className="h-4 w-4 shrink-0 text-emerald-400" />
              ) : (
                <ShieldOff className="h-4 w-4 shrink-0 text-zinc-600" />
              )}
            </button>
          );
        })}
      </div>

      {/* Editable Cypher Console */}
      <div className="flex flex-1 flex-col overflow-hidden p-3 gap-2">
        <div className="flex flex-wrap gap-1.5">
          {PRESETS.map((preset) => (
            <button
              key={preset.label}
              onClick={() => {
                setQuery(preset.cypher);
                handleRun(preset.cypher);
              }}
              className="rounded border border-zinc-800 bg-zinc-900 px-2 py-1 font-mono text-[10px] text-zinc-300 hover:border-zinc-600 hover:text-white"
            >
              {preset.label}
            </button>
          ))}
        </div>

        <textarea
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          rows={5}
          spellCheck={false}
          className="cypher-input w-full resize-none rounded border border-zinc-800 bg-zinc-900/80 p-2.5 text-xs text-emerald-200 focus:border-emerald-500/60 focus:outline-none"
        />

        <div className="flex items-center justify-between gap-2">
          <span className="font-mono text-[11px] text-zinc-500">
            {result ? `${result.rows.length} row(s) · ${result.elapsedMs}ms` : 'Ready'}
          </span>
          <div className="flex items-center gap-1.5">
            <button
              onClick={handleCopy}
              className="flex items-center gap-1 rounded border border-zinc-800 bg-zinc-900 px-2 py-1 font-mono text-[11px] text-zinc-300 hover:border-zinc-700 hover:text-white"
              title="Copy Cypher"
            >
              {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
              {copied ? 'Copied' : 'Copy Cypher'}
            </button>
            <button
              onClick={() => handleRun()}
              className="flex items-center gap-1.5 rounded border border-emerald-500/40 bg-emerald-950/60 px-3 py-1 font-mono text-xs font-medium text-emerald-300 hover:bg-emerald-900/60"
            >
              <Play className="h-3 w-3" />
              Run Cypher
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-auto rounded border border-zinc-800 bg-zinc-900/50 p-2">
          {result?.error ? (
            <pre className="whitespace-pre-wrap font-mono text-[11px] text-rose-400">{result.error}</pre>
          ) : result ? (
            <pre className="whitespace-pre-wrap break-all font-mono text-[11px] text-zinc-300">
              {JSON.stringify(result.rows, null, 2)}
            </pre>
          ) : (
            <div className="font-mono text-[11px] text-zinc-500">
              Click a preset or run any Cypher query directly inside @relate/relate-wasm.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
