import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { RelateDb } from '@relate/relate-wasm';
import { Activity, ShieldAlert, Zap } from 'lucide-react';
import { GraphCanvas } from './components/GraphCanvas';
import { Inspector } from './components/Inspector';
import { PolicyLab } from './components/PolicyLab';
import { TimelineBar } from './components/TimelineBar';
import { executeCypher, loadScenarioIntoWasm } from './lib/relateWasm';
import type { CypherWireResult, GraphEdge, GraphNode, WasmBundle } from './types/graph';

export function App() {
  const [bundle, setBundle] = useState<WasmBundle | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [scenarioIdx, setScenarioIdx] = useState(0);
  const [upToStep, setUpToStep] = useState(1);
  const [isPlaying, setIsPlaying] = useState(false);
  const [enabledPolicies, setEnabledPolicies] = useState<Set<string>>(
    () => new Set(['POL-01', 'POL-02', 'POL-03', 'POL-04'])
  );
  const [liveVerdicts, setLiveVerdicts] = useState<
    Record<string, { decision: 'ALLOW' | 'BLOCKED'; policyId: string | null; latencyMs: number }>
  >({});
  const [wasmLoadMs, setWasmLoadMs] = useState<number>(0);
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);
  const dbRef = useRef<RelateDb | null>(null);

  useEffect(() => {
    fetch('/wasm-bundle.json')
      .then((res) => {
        if (!res.ok) throw new Error(`Failed to load wasm-bundle.json (${res.status})`);
        return res.json() as Promise<WasmBundle>;
      })
      .then((data) => {
        setBundle(data);
        if (data.scenarios[0]) {
          setUpToStep(data.scenarios[0].steps.length);
        }
      })
      .catch((err: unknown) => setError(String(err)));
  }, []);

  const activeScenario = bundle?.scenarios[scenarioIdx] ?? null;

  useEffect(() => {
    if (!bundle || !activeScenario) return;
    let cancelled = false;
    loadScenarioIntoWasm(activeScenario, bundle.policies, enabledPolicies, upToStep)
      .then(({ db, loadMs, liveVerdicts: verdicts }) => {
        if (cancelled) return;
        dbRef.current = db;
        setWasmLoadMs(loadMs);
        setLiveVerdicts(verdicts);
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(String(err));
      });
    return () => {
      cancelled = true;
    };
  }, [bundle, activeScenario, enabledPolicies, upToStep]);

  useEffect(() => {
    if (!isPlaying || !activeScenario) return;
    const maxStep = activeScenario.steps.length;
    if (upToStep >= maxStep) {
      setIsPlaying(false);
      return;
    }
    const timer = window.setTimeout(() => {
      setUpToStep((s) => Math.min(maxStep, s + 1));
    }, 900);
    return () => window.clearTimeout(timer);
  }, [isPlaying, upToStep, activeScenario]);

  const handleSelectScenario = (idx: number) => {
    setIsPlaying(false);
    setScenarioIdx(idx);
    setSelectedNode(null);
    setSelectedEdge(null);
    const next = bundle?.scenarios[idx];
    if (next) setUpToStep(next.steps.length);
  };

  const handleTogglePolicy = (id: string) => {
    setEnabledPolicies((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleRunCypher = useCallback((query: string): CypherWireResult | null => {
    if (!dbRef.current) return null;
    return executeCypher(dbRef.current, query, null);
  }, []);

  const blockedCount = useMemo(
    () => Object.values(liveVerdicts).filter((v) => v.decision === 'BLOCKED').length,
    [liveVerdicts]
  );

  const avgPolicyMs = useMemo(() => {
    const vals = Object.values(liveVerdicts).map((v) => v.latencyMs);
    if (vals.length === 0) return '0.0';
    return (vals.reduce((a, b) => a + b, 0) / vals.length).toFixed(2);
  }, [liveVerdicts]);

  if (error) {
    return (
      <div className="flex h-screen items-center justify-center bg-[#09090b] p-6 text-rose-400 font-mono text-sm">
        Error: {error}
      </div>
    );
  }

  if (!bundle || !activeScenario) {
    return (
      <div className="flex h-screen items-center justify-center bg-[#09090b] text-zinc-400 font-mono text-sm">
        Booting @relate/relate-wasm forensic engine...
      </div>
    );
  }

  return (
    <div className="flex h-screen flex-col bg-[#09090b] text-zinc-100 overflow-hidden">
      {/* Top Bar */}
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800 bg-zinc-950 px-4 py-2.5">
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 font-mono text-sm font-bold tracking-tight text-white">
            <ShieldAlert className="h-4 w-4 text-rose-500" />
            TRIPWIRE
          </div>
          <span className="hidden sm:inline text-xs text-zinc-500 font-mono">
            Embedded Causal Policy &amp; Taint Circuit-Breaker
          </span>
        </div>

        {/* Scenario Switcher */}
        <div className="flex items-center gap-1.5 overflow-x-auto">
          {bundle.scenarios.map((scen, idx) => (
            <button
              key={scen.session_id}
              onClick={() => handleSelectScenario(idx)}
              className={`rounded border px-2.5 py-1 font-mono text-xs transition ${
                idx === scenarioIdx
                  ? 'border-zinc-500 bg-zinc-800 text-white'
                  : 'border-zinc-800 bg-zinc-900/60 text-zinc-400 hover:border-zinc-700 hover:text-zinc-200'
              }`}
            >
              S{idx + 1}
            </button>
          ))}
        </div>

        {/* Latency & Stats Badges */}
        <div className="flex items-center gap-2 font-mono text-[11px]">
          <span className="flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-950/40 px-2 py-1 text-emerald-300">
            <Zap className="h-3 w-3" />
            WASM Cypher: {avgPolicyMs}ms
          </span>
          <span className="hidden md:inline rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-zinc-400">
            vs Cloud DB ~120ms RTT
          </span>
          <span className="flex items-center gap-1 rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-zinc-300">
            <Activity className="h-3 w-3 text-sky-400" />
            {activeScenario.nodes.length}N · {activeScenario.edges.length}E ·{' '}
            <span className={blockedCount > 0 ? 'text-rose-400 font-semibold' : 'text-emerald-400'}>
              {blockedCount} blocked
            </span>
          </span>
          <span className="hidden lg:inline text-zinc-500">sync {wasmLoadMs}ms</span>
        </div>
      </header>

      {/* Scenario Subtitle */}
      <div className="border-b border-zinc-800/80 bg-zinc-950/60 px-4 py-1.5 font-mono text-xs text-zinc-400">
        {activeScenario.title}
      </div>

      {/* Main Split Workspace */}
      <div className="flex flex-1 overflow-hidden">
        <div className="flex flex-1 flex-col overflow-hidden">
          <div className="flex-1 overflow-hidden">
            <GraphCanvas
              scenarioNodes={activeScenario.nodes}
              scenarioEdges={activeScenario.edges}
              steps={activeScenario.steps}
              upToStep={upToStep}
              liveVerdicts={liveVerdicts}
              onSelectNode={(n) => {
                setSelectedEdge(null);
                setSelectedNode(n);
              }}
              onSelectEdge={(e) => {
                setSelectedNode(null);
                setSelectedEdge(e);
              }}
            />
          </div>
          <TimelineBar
            steps={activeScenario.steps}
            upToStep={upToStep}
            isPlaying={isPlaying}
            liveVerdicts={liveVerdicts}
            onChangeStep={(s) => {
              setIsPlaying(false);
              setUpToStep(s);
            }}
            onTogglePlay={() => {
              if (!isPlaying && upToStep >= activeScenario.steps.length) {
                setUpToStep(1);
              }
              setIsPlaying((p) => !p);
            }}
          />
        </div>

        <Inspector
          selectedNode={selectedNode}
          selectedEdge={selectedEdge}
          onClose={() => {
            setSelectedNode(null);
            setSelectedEdge(null);
          }}
        />

        <PolicyLab
          policies={bundle.policies}
          enabledPolicyIds={enabledPolicies}
          onTogglePolicy={handleTogglePolicy}
          onRunCypher={handleRunCypher}
        />
      </div>
    </div>
  );
}

export default App;
