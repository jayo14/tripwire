import { ChevronLeft, ChevronRight, Pause, Play, RotateCcw } from 'lucide-react';
import type { TimelineStep } from '../types/graph';

interface TimelineBarProps {
  steps: TimelineStep[];
  upToStep: number;
  isPlaying: boolean;
  liveVerdicts: Record<string, { decision: 'ALLOW' | 'BLOCKED'; policyId: string | null; latencyMs: number }>;
  onChangeStep: (step: number) => void;
  onTogglePlay: () => void;
}

export function TimelineBar({
  steps,
  upToStep,
  isPlaying,
  liveVerdicts,
  onChangeStep,
  onTogglePlay,
}: TimelineBarProps) {
  const maxStep = steps.length;
  const current = steps.find((s) => s.seq === upToStep);
  const currentVerdict = current ? liveVerdicts[current.call_id] : undefined;

  return (
    <div className="border-t border-zinc-800 bg-zinc-950/95 px-4 py-2.5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <button
            onClick={() => onChangeStep(1)}
            className="rounded border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-300 hover:border-zinc-700 hover:text-white"
            title="Reset to Step 1"
          >
            <RotateCcw className="h-3.5 w-3.5" />
          </button>
          <button
            onClick={() => onChangeStep(Math.max(1, upToStep - 1))}
            disabled={upToStep <= 1}
            className="rounded border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-300 hover:border-zinc-700 disabled:opacity-40"
            title="Previous Step"
          >
            <ChevronLeft className="h-3.5 w-3.5" />
          </button>
          <button
            onClick={onTogglePlay}
            className="flex items-center gap-1.5 rounded border border-emerald-500/40 bg-emerald-950/40 px-2.5 py-1 text-xs font-medium text-emerald-300 hover:bg-emerald-900/50"
          >
            {isPlaying ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
            {isPlaying ? 'Pause' : 'Replay'}
          </button>
          <button
            onClick={() => onChangeStep(Math.min(maxStep, upToStep + 1))}
            disabled={upToStep >= maxStep}
            className="rounded border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-300 hover:border-zinc-700 disabled:opacity-40"
            title="Next Step"
          >
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
          <span className="ml-2 font-mono text-xs text-zinc-400">
            Step <span className="text-zinc-100 font-semibold">{upToStep}</span> / {maxStep}
          </span>
        </div>

        <div className="flex items-center gap-1.5 overflow-x-auto">
          {steps.map((s) => {
            const v = liveVerdicts[s.call_id];
            const blocked = v ? v.decision === 'BLOCKED' : s.decision === 'BLOCKED';
            const active = s.seq === upToStep;
            const past = s.seq <= upToStep;
            return (
              <button
                key={s.call_id}
                onClick={() => onChangeStep(s.seq)}
                className={`rounded border px-2 py-1 font-mono text-[11px] transition ${
                  active
                    ? blocked
                      ? 'border-rose-500 bg-rose-950/80 text-rose-200'
                      : 'border-emerald-500 bg-emerald-950/80 text-emerald-200'
                    : past
                    ? blocked
                      ? 'border-rose-900/70 bg-rose-950/30 text-rose-400'
                      : 'border-zinc-700 bg-zinc-900 text-zinc-300'
                    : 'border-zinc-800 bg-zinc-950 text-zinc-600'
                }`}
              >
                #{s.seq} {s.tool}
              </button>
            );
          })}
        </div>

        {current && (
          <div className="font-mono text-xs text-zinc-400">
            <span
              className={
                (currentVerdict?.decision ?? current.decision) === 'BLOCKED'
                  ? 'text-rose-400 font-semibold'
                  : 'text-emerald-400 font-semibold'
              }
            >
              {currentVerdict?.decision ?? current.decision}
            </span>
            {' · '}
            <span className="text-zinc-300">{current.args_summary}</span>
          </div>
        )}
      </div>
    </div>
  );
}
