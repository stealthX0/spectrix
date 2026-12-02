/** One task: type label, prompt, answer control, flag, Sure/Unsure, hints (practice), reset, exhibit shortcuts. */
import { useRef, useState } from 'react';
import type { Answer, Artifact, Mode, PublicTask } from '../../../shared/pbq/types';
import { ConfirmDialog } from '../cysa/Overlays';
import { QuestionBody, type Feedback } from './Questions';
import { Btn, TYPE_LABEL } from './ui';

export interface TaskCardProps {
  task: PublicTask;
  index: number;
  total: number;
  mode: Mode;
  answer?: Answer;
  readOnly: boolean;
  flagged: boolean;
  confidence?: 'sure' | 'unsure';
  hintsUsed: number;
  /** Hint texts already revealed (requested deliberately, PRACTICE only). */
  hintTexts: string[];
  feedback?: Feedback;
  /** Exhibits, for the simulated terminal. */
  exhibits?: readonly Artifact[];
  onAnswer: (a: Answer) => void;
  onReset: () => void;
  onFlag: () => void;
  onConfidence: (v: 'sure' | 'unsure' | null) => void;
  onHint: () => void;
  onOpenExhibit?: (id: string) => void;
  onFocusTask: () => void;
}

export function TaskCard(p: TaskCardProps) {
  const [confirmReset, setConfirmReset] = useState(false);
  const [confirmHint, setConfirmHint] = useState(false);
  const t = p.task;
  const heading = useRef<HTMLHeadingElement>(null);
  /** After a confirm, the button that opened it may be gone (last hint used, answer reset): keep focus in the task. */
  const keepFocus = () => window.setTimeout(() => { const a = document.activeElement; if (!a || a === document.body) heading.current?.focus(); }, 60);
  const selectText = t.type === 'multi' ? (t.selectCount ? `Select ${t.selectCount}` : 'Select all that apply') : t.type === 'hotspot' ? `Select ${t.selectCount ?? 'all that apply'}` : t.type === 'single' ? 'Select 1' : '';
  return (
    <article aria-labelledby={`task-h-${t.id}`} className="rounded-2xl border border-line bg-panel/60 p-3 sm:p-4" onFocusCapture={p.onFocusTask} onPointerDown={p.onFocusTask}>
      <header className="mb-2 flex flex-wrap items-center gap-2 text-xs text-muted">
        <span className="font-semibold text-fg">Task {p.index + 1} of {p.total}</span>
        <span>· {TYPE_LABEL[t.type]}</span>
        {selectText && <span>· {selectText}</span>}
        <span>· {t.points} {t.points === 1 ? 'point' : 'points'}</span>
        {p.flagged && <span className="text-amber">· ⚑ Flagged</span>}
      </header>
      <h3 ref={heading} tabIndex={-1} id={`task-h-${t.id}`} className="mb-3 break-words text-base font-medium leading-relaxed outline-none">{t.prompt}</h3>
      {p.onOpenExhibit && t.exhibitRefs.length > 0 && (
        <div className="mb-3 flex flex-wrap gap-2 lg:hidden">
          {t.exhibitRefs.map((id) => <Btn key={id} kind="ghost" onClick={() => p.onOpenExhibit!(id)}>Open Exhibit {id}</Btn>)}
        </div>
      )}
      <QuestionBody task={t} answer={p.answer} onAnswer={p.onAnswer} disabled={p.readOnly} feedback={p.feedback} exhibits={p.exhibits} />
      {p.hintTexts.length > 0 && (
        <div className="mt-3 space-y-1 rounded-xl border border-sky/30 bg-sky/5 p-3 text-sm">
          {p.hintTexts.map((h, i) => <p key={i}><span className="font-semibold text-sky">Hint {i + 1}:</span> {h}</p>)}
        </div>
      )}
      <footer className="mt-3 flex flex-wrap items-center gap-2">
        <Btn kind="ghost" aria-pressed={p.flagged} onClick={p.onFlag}>{p.flagged ? '⚑ Unflag' : '⚐ Flag for review'}</Btn>
        <div role="group" aria-label="Confidence (optional)" className="flex gap-1">
          <Btn kind="ghost" aria-pressed={p.confidence === 'sure'} disabled={p.readOnly} onClick={() => p.onConfidence(p.confidence === 'sure' ? null : 'sure')}>{p.confidence === 'sure' ? '● Sure' : '○ Sure'}</Btn>
          <Btn kind="ghost" aria-pressed={p.confidence === 'unsure'} disabled={p.readOnly} onClick={() => p.onConfidence(p.confidence === 'unsure' ? null : 'unsure')}>{p.confidence === 'unsure' ? '● Unsure' : '○ Unsure'}</Btn>
        </div>
        {p.mode === 'practice' && !p.readOnly && p.hintsUsed < t.hintCount && (
          <Btn kind="ghost" onClick={() => setConfirmHint(true)}>Show hint {p.hintsUsed + 1} of {t.hintCount} (−10%)</Btn>
        )}
        {!p.readOnly && p.answer && <Btn kind="ghost" onClick={() => setConfirmReset(true)}>Reset</Btn>}
      </footer>
      {confirmReset && (
        <ConfirmDialog title="Reset this task?" confirmLabel="Reset" danger onConfirm={() => { p.onReset(); setConfirmReset(false); keepFocus(); }} onCancel={() => setConfirmReset(false)}>
          This clears your answer to task {p.index + 1}. Hints already used stay used.
        </ConfirmDialog>
      )}
      {confirmHint && (
        <ConfirmDialog title={`Show hint ${p.hintsUsed + 1}?`} confirmLabel="Show hint" onConfirm={() => { p.onHint(); setConfirmHint(false); keepFocus(); }} onCancel={() => setConfirmHint(false)}>
          Each hint costs 10% of this task&apos;s points and cannot be undone, even by resetting or refreshing.
        </ConfirmDialog>
      )}
    </article>
  );
}
