/**
 * What the analyst sees while a lookup's stages are still running: one line per stage and no result. URL Intelligence and
 * File Analysis show this until every stage (lookups, the rendered-page capture and its analysis, content analysis) has
 * finished, so the verdict is never shown from part of the evidence and then changed under the analyst.
 */
import type { ReactNode } from 'react';
import { Spinner } from './ui';

export type StageState = 'done' | 'running' | 'waiting' | 'none';
export interface Stage { id: string; label: string; state: StageState; note?: string }

const MARK: Record<StageState, string> = { done: '✓', running: '…', waiting: '·', none: '–' };

export function StageProgress({ title, stages, action }: { title: string; stages: Stage[]; action?: ReactNode }) {
  return (
    <div className="space-y-3 rounded-xl border border-line bg-bg2/60 p-4" role="status" aria-live="polite" aria-label="Analysis in progress">
      <Spinner label={title} />
      <ul className="space-y-1.5 text-sm">
        {stages.map((s) => (
          <li key={s.id} className="flex flex-wrap items-center gap-2">
            <span aria-hidden className="w-4 text-center text-muted">{MARK[s.state]}</span>
            <span className={`font-medium ${s.state === 'waiting' || s.state === 'none' ? 'text-muted' : ''}`}>{s.label}</span>
            {s.note && <span className="text-xs text-muted">{s.state === 'running' ? 'running: ' : s.state === 'waiting' ? 'waiting: ' : ''}{s.note}</span>}
          </li>
        ))}
      </ul>
      {action}
    </div>
  );
}
