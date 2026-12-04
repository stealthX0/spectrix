/** The PBQ screen: header, exhibits, active task, navigator, review screen and sticky bottom bar. No timer. */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { DIFFICULTY } from '../../../shared/pbq/difficulty';
import { toPublicTask } from '../../../shared/pbq/public';
import { isAnswered } from '../../../shared/pbq/scoring';
import { topicInfo } from '../../../shared/pbq/topics';
import type { Settings } from '../../../shared/pbq/lists';
import type { GeneratedPbq, TopicId } from '../../../shared/pbq/types';
import { ConfirmDialog } from '../cysa/Overlays';
import { ExhibitViewer } from './ExhibitViewer';
import { QuickRef } from './QuickRef';
import { TaskCard } from './TaskCard';
import { Terminal } from './Terminal';
import { Btn, LEVEL_TONE, MODE_LABEL, MODE_TONE, Modal, Tag } from './ui';
import type { Lab } from './useLab';

interface Props { lab: Lab; settings: Settings; setSettings: (s: Partial<Settings>) => void; onExit: () => void; onOpenSettings: () => void }

const topicLabel = (p: GeneratedPbq) => (p.sample ? 'Sample' : [...new Set(p.tasks.map((t) => t.topic))].map((t) => topicInfo(t as TopicId).name).join(' + '));

export function RunView({ lab, settings, setSettings, onExit, onOpenSettings }: Props) {
  const run = lab.run!;
  const pbq = lab.pbqs[run.index];
  const st = run.states[run.index];
  /** Text exhibits a simulated terminal can read (log, table and terminal kinds), for the L2/L3 exhibit terminal. */
  const logExhibits = useMemo(() => (pbq?.artifacts ?? []).filter((a) => a.kind === 'log' || a.kind === 'table' || a.kind === 'terminal'), [pbq]);
  const tasks = pbq.tasks;
  const publicTasks = useMemo(() => tasks.map(toPublicTask), [tasks]);
  const task = publicTasks[st.active] ?? publicTasks[0];
  const examLike = run.mode !== 'practice';
  const [pane, setPane] = useState<'exhibits' | 'tasks'>('tasks');
  const [exhibit, setExhibit] = useState(0);
  const [returnTo, setReturnTo] = useState<number | null>(null);
  const [confirmSubmit, setConfirmSubmit] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);
  // Bumped on a whole-PBQ reset so every task card remounts and drops any local, unsaved input state.
  const [resetN, setResetN] = useState(0);
  const [help, setHelp] = useState(false);
  const [ref, setRef] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const tasksPane = useRef<HTMLDivElement>(null);

  useEffect(() => { heading.current?.focus(); setExhibit(0); }, [run.index, run.runId]);
  useEffect(() => { if (run.phase === 'review') heading.current?.focus(); }, [run.phase]);

  const answeredCount = (i: number) => lab.pbqs[i].tasks.filter((t) => isAnswered(t, run.states[i].answers[t.id])).length;
  const unanswered = run.items.flatMap((_, i) => lab.pbqs[i].tasks.flatMap((t, j) => (isAnswered(t, run.states[i].answers[t.id]) ? [] : [{ i, j }])));
  const flaggedList = run.items.flatMap((_, i) => lab.pbqs[i].tasks.flatMap((t, j) => (run.states[i].flags.includes(t.id) ? [{ i, j }] : [])));
  const name = (x: { i: number; j: number }) => (run.items.length > 1 ? `PBQ ${x.i + 1}, task ${x.j + 1}` : `task ${x.j + 1}`);

  const goTask = useCallback((j: number) => { lab.dispatch({ type: 'pbq', action: { type: 'goto', index: j, count: tasks.length } }); lab.touch(tasks[j]?.id); }, [lab, tasks]);
  const go = (x: { i: number; j: number }) => { lab.dispatch({ type: 'item', index: x.i }); window.setTimeout(() => { lab.dispatch({ type: 'pbq', action: { type: 'goto', index: x.j, count: lab.pbqs[x.i].tasks.length } }); lab.touch(lab.pbqs[x.i].tasks[x.j]?.id); }, 0); setPane('tasks'); };

  const onMark = useCallback((artifactId: string, line: number) => lab.dispatch({ type: 'pbq', action: { type: 'mark', artifactId, line } }), [lab]);
  const onFont = useCallback((n: number) => setSettings({ fontStep: n }), [setSettings]);
  const onWrap = useCallback((w: boolean) => setSettings({ wrap: w }), [setSettings]);
  const openExhibit = (id: string) => { const i = pbq.artifacts.findIndex((a) => a.id === id); if (i >= 0) setExhibit(i); setReturnTo(st.active); setPane('exhibits'); };

  const doResetAll = () => { setConfirmReset(false); lab.dispatch({ type: 'pbq', action: { type: 'reset-all' } }); setResetN((n) => n + 1); setPane('tasks'); lab.touch(tasks[0]?.id); };
  const requestSubmit = () => { if (unanswered.length) setConfirmSubmit(true); else doSubmit(); };
  const doSubmit = () => { setConfirmSubmit(false); lab.submit(); };

  // Keyboard shortcuts (disabled while typing).
  useEffect(() => {
    if (!settings.shortcuts) return;
    const onKey = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement;
      if (e.ctrlKey || e.metaKey || e.altKey || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName) || el.isContentEditable || document.querySelector('[role="dialog"]')) return;
      if (e.key === 'n') goTask(Math.min(tasks.length - 1, st.active + 1));
      else if (e.key === 'p') goTask(Math.max(0, st.active - 1));
      else if (e.key === 'f') lab.dispatch({ type: 'pbq', action: { type: 'flag', taskId: task.id } });
      else if (e.key === '?') setHelp(true);
      else if (/^[1-9]$/.test(e.key) && Number(e.key) <= pbq.artifacts.length) { setExhibit(Number(e.key) - 1); setPane('exhibits'); }
      else return;
      e.preventDefault();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [settings.shortcuts, goTask, tasks.length, st.active, task.id, pbq.artifacts.length, lab]);

  const hintTexts = tasks[st.active] ? tasks[st.active].hints.slice(0, st.hints[task.id] ?? 0) : [];

  const header = (
    <div className="mb-3 flex flex-wrap items-center gap-2">
      <h1 ref={heading} tabIndex={-1} className="mr-auto min-w-0 break-words text-lg font-semibold outline-none sm:text-xl">{pbq.title}</h1>
      <Tag tone={MODE_TONE[run.mode]}>{MODE_LABEL[run.mode]}</Tag>
      <Tag tone={LEVEL_TONE[pbq.level]}>{DIFFICULTY[pbq.level].label}</Tag>
      {lab.run!.items[run.index].isReplay && <Tag tone="muted">Replay</Tag>}
      {run.mode === 'practice' && <Btn kind="ghost" onClick={() => setRef(true)}>Quick reference</Btn>}
      <Btn kind="ghost" onClick={() => setHelp(true)} aria-label="Keyboard shortcuts and help">?</Btn>
      <Btn kind="ghost" onClick={onOpenSettings}>Settings</Btn>
      <Btn kind="ghost" onClick={onExit}>Exit</Btn>
    </div>
  );

  if (run.phase === 'review') {
    return (
      <div className="[&_*]:scroll-mt-32 [&_*]:scroll-mb-28">
        {header}
        <section aria-labelledby="pbq-review-h" className="rounded-2xl border border-line bg-panel/60 p-4">
          <h2 id="pbq-review-h" className="mb-2 text-lg font-semibold">Review before you submit</h2>
          <p className="mb-3 text-sm text-muted">{unanswered.length ? `${unanswered.length} unanswered` : 'Every task is answered'}{flaggedList.length ? `, ${flaggedList.length} flagged` : ''}. You can still go back and change answers.</p>
          {[['Unanswered', unanswered], ['Flagged', flaggedList]].map(([label, list]) => (list as typeof unanswered).length > 0 && (
            <div key={label as string} className="mb-3">
              <h3 className="mb-1 text-sm font-semibold">{label as string}</h3>
              <ul className="flex flex-wrap gap-2">{(list as typeof unanswered).map((x) => <li key={`${x.i}-${x.j}`}><Btn onClick={() => go(x)}>{name(x)}</Btn></li>)}</ul>
            </div>
          ))}
          <div className="mt-4 flex flex-wrap gap-2">
            <Btn onClick={() => lab.dispatch({ type: 'back-to-answering' })}>Back to questions</Btn>
            <Btn kind="primary" onClick={requestSubmit}>{run.items.length > 1 ? 'Submit mock exam' : 'Submit'}</Btn>
          </div>
        </section>
        {confirmSubmit && <SubmitConfirm names={unanswered.map(name)} onConfirm={doSubmit} onCancel={() => setConfirmSubmit(false)} />}
      </div>
    );
  }

  return (
    <div className="[&_*]:scroll-mt-32 [&_*]:scroll-mb-28">
      {header}
      <p className="mb-2 text-sm text-muted">{pbq.intro} {pbq.context}</p>
      {(examLike || tasks.length > 1) && (
        <nav aria-label="Question navigator" className="mb-3 flex flex-wrap gap-2 text-sm">
          {run.items.map((_, i) => (
            <div key={i} className="flex flex-wrap items-center gap-1 rounded-xl border border-line px-2 py-1">
              {run.items.length > 1 && <Btn kind={i === run.index ? 'primary' : 'ghost'} aria-current={i === run.index ? 'step' : undefined} onClick={() => lab.dispatch({ type: 'item', index: i })}>PBQ {i + 1} ({answeredCount(i)}/{lab.pbqs[i].tasks.length})</Btn>}
              {i === run.index && tasks.map((t, j) => {
                const done = isAnswered(t, st.answers[t.id]);
                const fl = st.flags.includes(t.id);
                return <Btn key={t.id} kind={j === st.active ? 'primary' : 'ghost'} aria-current={j === st.active ? 'step' : undefined} aria-label={`Task ${j + 1}, ${done ? 'answered' : 'unanswered'}${fl ? ', flagged' : ''}`} onClick={() => goTask(j)}>{j + 1}<span aria-hidden="true" className={`text-[10px] ${done ? 'text-teal' : 'opacity-50'} ${j === st.active ? 'text-current' : ''}`}>{done ? '●' : '○'}</span>{fl ? <span aria-hidden="true" className="text-amber">⚑</span> : null}</Btn>;
              })}
            </div>
          ))}
        </nav>
      )}
      <div role="group" aria-label="View" className="sticky top-[57px] z-20 -mx-1 mb-3 grid grid-cols-2 gap-1 rounded-xl border border-line bg-panel p-1 lg:hidden">
        <Btn kind={pane === 'exhibits' ? 'primary' : 'ghost'} aria-pressed={pane === 'exhibits'} onClick={() => setPane('exhibits')}>Exhibits</Btn>
        <Btn kind={pane === 'tasks' ? 'primary' : 'ghost'} aria-pressed={pane === 'tasks'} onClick={() => setPane('tasks')}>Tasks ({st.active + 1}/{tasks.length})</Btn>
      </div>
      <div className="lg:grid lg:h-[calc(100dvh-13rem)] lg:min-h-[28rem] lg:grid-cols-2 lg:gap-4">
        <div className={`${pane === 'exhibits' ? 'block' : 'hidden'} min-w-0 lg:block lg:overflow-y-auto lg:pr-1`}>
          <h2 className="sr-only">Exhibits</h2>
          {returnTo !== null && <Btn kind="ghost" className="mb-2 lg:hidden" onClick={() => { setPane('tasks'); setReturnTo(null); }}>← Back to task {returnTo + 1}</Btn>}
          <ExhibitViewer
            artifacts={pbq.artifacts} active={exhibit} onActive={setExhibit} marks={st.marks} onMark={onMark}
            fontStep={settings.fontStep} onFont={onFont} wrap={settings.wrap} onWrap={onWrap} lineNumbers={settings.lineNumbers}
            allowFilter={run.mode === 'practice'} attribution={pbq.attribution}
          />
          {pbq.level >= 2 && !st.submitted && logExhibits.length > 0 && (
            <details className="mt-3 rounded-lg border border-line p-2">
              <summary className="flex min-h-11 cursor-pointer touch-manipulation items-center text-sm font-semibold">Terminal over the log exhibits</summary>
              <p className="mb-2 text-sm text-muted">Simulated, read-only: grep, sort, uniq, wc and friends over every log and table exhibit. Nothing runs on a real system.</p>
              <Terminal taskId={`pbq-${run.index}-logs`} exhibits={logExhibits} />
            </details>
          )}
          <label className="mt-3 block">
            <span className="text-sm font-semibold">Scratchpad</span>
            <textarea value={st.scratch} onChange={(e) => lab.dispatch({ type: 'pbq', action: { type: 'scratch', text: e.target.value } })} rows={3} className="mt-1 w-full rounded-lg border border-line2 bg-bg2 p-2 text-base text-fg" placeholder="Your notes (saved with this PBQ on this device)" />
          </label>
        </div>
        <div ref={tasksPane} className={`${pane === 'tasks' ? 'block' : 'hidden'} min-w-0 lg:block lg:overflow-y-auto lg:pr-1`}>
          <h2 className="sr-only">Current task</h2>
          <TaskCard
            key={`${run.index}-${task.id}-${resetN}`}
            task={task} index={st.active} total={tasks.length} mode={st.mode} answer={st.answers[task.id]} readOnly={st.submitted}
            flagged={st.flags.includes(task.id)} confidence={st.confidence[task.id]} hintsUsed={st.hints[task.id] ?? 0} hintTexts={hintTexts}
            onAnswer={(a) => { lab.dispatch({ type: 'pbq', action: { type: 'answer', taskId: task.id, answer: a } }); lab.touch(task.id); }}
            onReset={() => lab.dispatch({ type: 'pbq', action: { type: 'reset', taskId: task.id } })}
            onFlag={() => lab.dispatch({ type: 'pbq', action: { type: 'flag', taskId: task.id } })}
            onConfidence={(v) => lab.dispatch({ type: 'pbq', action: { type: 'confidence', taskId: task.id, value: v } })}
            onHint={() => lab.dispatch({ type: 'pbq', action: { type: 'hint', taskId: task.id, max: task.hintCount } })}
            onOpenExhibit={openExhibit} onFocusTask={() => lab.touch(task.id)} exhibits={pbq.artifacts}
          />
        </div>
      </div>
      <div className="sticky bottom-0 z-20 -mx-4 mt-4 flex flex-wrap items-center gap-2 border-t border-line bg-panel/95 px-4 pb-[max(0.5rem,env(safe-area-inset-bottom))] pt-2 backdrop-blur sm:-mx-6 sm:px-6 lg:-mx-8 lg:px-8">
        <span className="mr-auto text-sm text-muted" aria-live="polite"><span className="sr-only">Answered: </span>{answeredCount(run.index)}/{tasks.length}<span className="hidden sm:inline"> answered</span></span>
        {!st.submitted && <Btn kind="ghost" disabled={answeredCount(run.index) === 0 && !st.flags.length && !Object.keys(st.confidence).length} onClick={() => setConfirmReset(true)}>Reset PBQ</Btn>}
        <Btn disabled={st.active === 0} onClick={() => goTask(st.active - 1)} aria-label="Prev task">←<span className="hidden sm:inline"> Prev</span></Btn>
        <Btn disabled={st.active >= tasks.length - 1} onClick={() => goTask(st.active + 1)} aria-label="Next task"><span className="hidden sm:inline">Next </span>→</Btn>
        {examLike ? <Btn kind="primary" onClick={() => lab.dispatch({ type: 'review' })}>Review</Btn> : <Btn kind="primary" onClick={requestSubmit}>Submit</Btn>}
      </div>
      {confirmSubmit && <SubmitConfirm names={unanswered.map(name)} onConfirm={doSubmit} onCancel={() => setConfirmSubmit(false)} />}
      {confirmReset && (
        <ConfirmDialog title="Reset this PBQ?" danger confirmLabel="Reset all answers" cancelLabel="Keep my answers" onConfirm={doResetAll} onCancel={() => setConfirmReset(false)}>
          Every answer, confidence rating and flag in this PBQ{run.items.length > 1 ? ` (PBQ ${run.index + 1})` : ''} will be cleared and you will return to task 1. Hints you have used, your line marks and your scratchpad are kept. This cannot be undone.
        </ConfirmDialog>
      )}
      {ref && run.mode === 'practice' && <QuickRef onClose={() => setRef(false)} />}
      {help && (
        <Modal title="Help and shortcuts" onClose={() => setHelp(false)}>
          <ul className="space-y-1 text-sm">
            <li><kbd>n</kbd> / <kbd>p</kbd> next / previous task</li>
            <li><kbd>f</kbd> flag the current task</li>
            <li><kbd>1</kbd>–<kbd>9</kbd> open an exhibit</li>
            <li><kbd>?</kbd> this help</li>
          </ul>
          <p className="mt-3 text-sm text-muted">Shortcuts are off while you type and can be turned off in Settings. Tap a line number to mark a line (your own aid; marks are saved with the PBQ). There is no timer.</p>
        </Modal>
      )}
    </div>
  );
}

function SubmitConfirm({ names, onConfirm, onCancel }: { names: string[]; onConfirm: () => void; onCancel: () => void }) {
  return (
    <ConfirmDialog title="Submit with unanswered tasks?" confirmLabel="Submit anyway" cancelLabel="Keep working" onConfirm={onConfirm} onCancel={onCancel}>
      Not answered yet: {names.join(', ')}. Unanswered tasks score zero.
    </ConfirmDialog>
  );
}
