/** Results and debrief: score summary, per-task cards, walkthrough with evidence highlighting, next actions. */
import { useEffect, useMemo, useRef, useState } from 'react';
import { conceptCard } from '../../../shared/pbq/concepts';
import { answerText, debriefMarkdown, outcomeText } from '../../../shared/pbq/debriefText';
import { DIFFICULTY } from '../../../shared/pbq/difficulty';
import { addFlag, contentVersion, FLAG_CATEGORY_LABEL, NOTE_MAX, type FlagCategory, type Settings } from '../../../shared/pbq/lists';
import { adaptiveSuggestion, ATTEMPTS, confidenceBuckets, AGGREGATES, weakestTopics, CONCEPT_SLOT, weakConcepts } from '../../../shared/pbq/progress';
import { toPublicTask } from '../../../shared/pbq/public';
import { pctText } from '../../../shared/pbq/scoring';
import { readSlot } from '../../../shared/pbq/storage';
import { formatMinutes } from '../../../shared/pbq/timeTracker';
import { topicInfo } from '../../../shared/pbq/topics';
import type { Level, TopicId } from '../../../shared/pbq/types';
import { kv, now, uid } from '../../lib/pbq/browser';
import { copyText, downloadText } from '../phishing/exportActions';
import { ExhibitViewer, type Highlight } from './ExhibitViewer';
import { QuestionBody } from './Questions';
import { Btn, Modal, Tag } from './ui';
import type { Lab } from './useLab';

interface Props { lab: Lab; settings: Settings; setSettings: (s: Partial<Settings>) => void; onHome: () => void; onAction: (a: 'next' | 'harder' | 'easier' | 'weak' | 'replay' | 'mock', level?: Level) => void }

export function Debrief({ lab, settings, setSettings, onHome, onAction }: Props) {
  const run = lab.run!;
  const res = lab.result!;
  const heading = useRef<HTMLHeadingElement>(null);
  const [onlyMissed, setOnlyMissed] = useState(false);
  const [view, setView] = useState(0);
  const [exhibit, setExhibit] = useState(0);
  const [hl, setHl] = useState<Record<string, Highlight> | undefined>(undefined);
  const [report, setReport] = useState<{ taskIdx: number; category: FlagCategory } | null>(null);
  const [copied, setCopied] = useState('');
  const [reported, setReported] = useState<Set<string>>(() => new Set());
  /** Task the reader jumped from to the exhibits, for the "Back to task" link. */
  const [from, setFrom] = useState<number | null>(null);
  useEffect(() => { heading.current?.focus(); }, []);

  const pbq = lab.pbqs[view];
  const score = res.scores[view];
  const st = run.states[view];
  const total = res.scores.reduce((s, x) => s + x.earned, 0) / Math.max(1e-9, res.scores.reduce((s, x) => s + x.possible, 0));
  const level = lab.pbqs[0].level;
  const suggestion = useMemo(() => (run.mode === 'mock' ? null : adaptiveSuggestion(readSlot(kv, ATTEMPTS))), [run.mode]);
  const buckets = confidenceBuckets(res.attempts.flatMap((a) => a.tasks));
  const breakdown = useMemo(() => {
    const m = new Map<string, { e: number; p: number }>();
    for (const a of res.attempts) for (const t of a.tasks) for (const k of [topicInfo(t.topic).name, t.domain]) { const c = m.get(k) ?? { e: 0, p: 0 }; c.e += t.earned; c.p += t.points; m.set(k, c); }
    return [...m.entries()];
  }, [res.attempts]);
  const showSessionReview = res.sessionCount > 0 && res.sessionCount % 3 === 0 && res.attempts.some((a) => !a.isReplay);
  const evidenceAll = (refs: { artifactId: string; lines: number[] }[], label: string) => {
    const out: Record<string, Highlight> = {};
    for (const r of refs) { const cur = out[r.artifactId] ?? { lines: new Set<number>(), label }; r.lines.forEach((l) => cur.lines.add(l)); out[r.artifactId] = cur; }
    return out;
  };
  const showEvidence = (refs: { artifactId: string; lines: number[] }[], label: string) => {
    if (!refs.length) return;
    setHl(evidenceAll(refs, label));
    const i = pbq.artifacts.findIndex((a) => a.id === refs[0].artifactId);
    if (i >= 0) setExhibit(i);
    document.getElementById('pbq-debrief-exhibits')?.scrollIntoView({ block: 'start' });
  };
  const md = () => debriefMarkdown(lab.pbqs, res.scores, run.states.map((s) => s.answers));
  const copy = async (text: string, what: string) => setCopied((await copyText(text)) ? `${what} copied` : 'Copy failed; use Download instead');
  const targetPerTask = (DIFFICULTY[pbq.level].targetMinutes[1] * 60_000) / pbq.tasks.length;

  return (
    <div className="[&_*]:scroll-mt-32">
      <h1 ref={heading} tabIndex={-1} className="text-xl font-semibold outline-none">Results{run.mode === 'mock' ? ': mock exam' : ''}</h1>
      <div aria-live="polite" className="mt-2 rounded-2xl border border-line bg-panel/60 p-4">
        <p className="text-3xl font-semibold">{pctText(total)}</p>
        <p className="text-sm text-muted">Practice score{run.items.some((i) => i.isReplay) ? ' (replay: not counted in your scoreboard)' : ''}. This does not predict a real exam result.</p>
        <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-sm">{breakdown.map(([k, v]) => <li key={k}>{k}: <b>{pctText(v.p ? v.e / v.p : 0)}</b></li>)}</ul>
        {res.saveFailed && <p className="mt-2 text-sm text-amber">This browser did not let the page save this attempt, so it is not in your history or scoreboard.</p>}
        {res.trimmed && <p className="mt-2 text-sm text-amber">Storage was full, so your oldest attempts were removed to save this one.</p>}
        {suggestion && <SuggestionBox s={suggestion} onTry={(l) => onAction('next', l)} />}
        {(buckets.confidentWrong.length > 0 || buckets.unsureRight.length > 0) && (
          <p className="mt-2 text-sm">
            {buckets.confidentWrong.length > 0 && <span className="mr-3 text-rose">Confident but wrong: {buckets.confidentWrong.length} (possible misconceptions)</span>}
            {buckets.unsureRight.length > 0 && <span className="text-amber">Unsure but right: {buckets.unsureRight.length} (shaky knowledge)</span>}
          </p>
        )}
        {showSessionReview && <SessionReview />}
      </div>

      <div className="mt-3 flex flex-wrap gap-2">
        <Btn kind="primary" onClick={() => onAction('next')}>Next PBQ</Btn>
        {level < 3 && <Btn onClick={() => onAction('harder')}>Harder</Btn>}
        {level > 1 && <Btn onClick={() => onAction('easier')}>Easier</Btn>}
        <Btn onClick={() => onAction('weak')}>Retry weak</Btn>
        {run.items.length === 1 && <Btn onClick={() => onAction('replay')}>Replay</Btn>}
        <Btn onClick={() => onAction('mock')}>Mock exam</Btn>
        <Btn kind="ghost" onClick={() => copy(debriefMarkdown(lab.pbqs, res.scores, run.states.map((s) => s.answers), false), 'Debrief')}>Copy debrief</Btn>
        <Btn kind="ghost" onClick={() => downloadText(`pbq-debrief-${now()}.md`, md(), 'text/markdown')}>Download debrief</Btn>
        <Btn kind="ghost" onClick={onHome}>PBQ home</Btn>
        <span role="status" className="self-center text-sm text-muted">{copied}</span>
      </div>

      {lab.pbqs.length > 1 && (
        <div role="group" aria-label="PBQ in this mock" className="mt-3 flex flex-wrap gap-2">
          {lab.pbqs.map((p, i) => <Btn key={i} kind={i === view ? 'primary' : 'ghost'} aria-pressed={i === view} onClick={() => { setView(i); setHl(undefined); setFrom(null); setExhibit(0); }}>PBQ {i + 1}: {pctText(res.scores[i].pct)}</Btn>)}
        </div>
      )}

      <div className="mt-3 flex flex-wrap items-center gap-2 text-sm">
        <span>Code:</span><code className="break-all rounded bg-bg2 px-2 py-1 font-mono">{pbq.code}</code>
        <Btn kind="ghost" onClick={() => copy(pbq.code, 'Code')}>Copy code</Btn>
        <span className="text-muted">Content version: <span className="font-mono">{contentVersion(pbq.code) || 'unknown'}</span></span>
      </div>

      <div className="mt-4 lg:grid lg:grid-cols-2 lg:gap-4">
        <section aria-labelledby="pbq-tasks-h" className="min-w-0">
          <div className="mb-2 flex items-center gap-3">
            <h2 id="pbq-tasks-h" className="text-lg font-semibold">Tasks</h2>
            <label className="flex min-h-11 items-center gap-2 text-sm"><input type="checkbox" className="size-5 accent-teal" checked={onlyMissed} onChange={(e) => setOnlyMissed(e.target.checked)} /> Show only missed</label>
          </div>
          {onlyMissed && score.tasks.every((x) => x.correct) && <p className="rounded-2xl border border-line bg-panel/60 p-3 text-sm text-muted">Nothing missed: every task in this PBQ is correct.</p>}
          {pbq.tasks.map((t, j) => {
            const s = score.tasks[j];
            if (onlyMissed && s.correct) return null;
            const card = !s.correct ? conceptCard(t.concept) : undefined;
            const spent = run.times[view]?.perTask[t.id] ?? 0;
            return (
              <article key={t.id} id={`pbq-debrief-task-${view}-${j}`} className="mb-3 rounded-2xl border border-line bg-panel/60 p-3">
                <header className="mb-1 flex flex-wrap items-center gap-2 text-xs">
                  <b>Task {j + 1}</b>
                  <Tag tone={s.correct ? 'green' : s.fraction > 0 ? 'amber' : 'rose'}>{s.correct ? '✓ Correct' : s.fraction > 0 ? `◐ Partial ${pctText(s.fraction)}` : '✗ Missed'}</Tag>
                  <span className="text-muted">{topicInfo(t.topic as TopicId).short} · {t.domain}</span>
                  {s.hintsUsed > 0 && <span className="text-sky">{s.hintsUsed} hint{s.hintsUsed > 1 ? 's' : ''} used</span>}
                  {st.confidence[t.id] && <span className="text-muted">You marked: {st.confidence[t.id]}</span>}
                </header>
                <p className="mb-2 break-words font-medium">{t.prompt}</p>
                <QuestionBody task={toPublicTask(t)} answer={st.answers[t.id]} onAnswer={() => undefined} disabled feedback={{ key: t.key, explanations: t.explanations }} exhibits={pbq.artifacts} />
                <p className="mt-2 text-sm"><b>Why:</b> {t.reason}</p>
                <p className="mt-1 text-sm"><b>Takeaway:</b> {t.takeaway}</p>
                {card && <div className="mt-2 rounded-xl border border-indigo/40 bg-indigo/5 p-2 text-sm"><b>Concept: {card.title}.</b> {card.body}</div>}
                <details className="mt-2 text-sm">
                  <summary className="min-h-11 cursor-pointer py-2 text-teal">Explain more</summary>
                  <p className="text-muted">{t.more ?? `Your answer: ${answerText(t, st.answers[t.id])}. Correct: ${answerText(t, t.key)}.`}</p>
                  {t.rules?.length ? <p className="mt-1 text-muted">Rules applied: {t.rules.join(', ')} (see the rule table in the docs).</p> : null}
                  <p className="mt-1 text-muted">Pacing: about {formatMinutes(spent)} on this task; the practice target is roughly {formatMinutes(targetPerTask)} per task at this level.</p>
                </details>
                <div className="mt-2 flex flex-wrap gap-2">
                  {t.evidenceRefs.length > 0 && <Btn kind="ghost" onClick={() => { setFrom(j); showEvidence(t.evidenceRefs, `Evidence T${j + 1}`); }}>Show evidence</Btn>}
                  {reported.has(`${view}-${t.id}`) ? <span className="self-center text-sm text-green">✓ Reported (saved on this device)</span> : <><Btn kind="ghost" onClick={() => setReport({ taskIdx: j, category: 'bad-question' })}>Report a bad question</Btn><Btn kind="ghost" onClick={() => setReport({ taskIdx: j, category: 'inaccuracy' })}>Report inaccuracy</Btn></>}
                </div>
              </article>
            );
          })}
        </section>
        <section aria-labelledby="pbq-walk-h" className="min-w-0">
          {pbq.metas.map((m, k) => { const o = outcomeText(m); return o ? <p key={k} className="mb-3 rounded-xl border border-indigo/40 bg-indigo/5 p-2 text-sm">{o}</p> : null; })}
          <h2 id="pbq-walk-h" className="mb-2 text-lg font-semibold">Analyst walkthrough</h2>
          <ol className="mb-4 space-y-2">
            {pbq.walkthrough.map((w, k) => (
              <li key={k} className="rounded-xl border border-line p-2 text-sm">
                <span className="mr-1 font-semibold">{k + 1}.</span>{w.text}
                {w.evidenceRefs?.length ? <Btn kind="ghost" className="ml-1" onClick={() => showEvidence(w.evidenceRefs!, `Step ${k + 1}`)}>Highlight lines</Btn> : null}
              </li>
            ))}
          </ol>
          <div id="pbq-debrief-exhibits">
            <h2 className="mb-2 text-lg font-semibold">Exhibits {hl ? '(evidence marked)' : ''}</h2>
            <div className="flex flex-wrap gap-2">
              {hl && from !== null && <Btn kind="ghost" className="lg:hidden" onClick={() => { document.getElementById(`pbq-debrief-task-${view}-${from}`)?.scrollIntoView({ block: 'start' }); }}>← Back to task {from + 1}</Btn>}
              {hl && <Btn kind="ghost" onClick={() => { setHl(undefined); setFrom(null); }}>Clear markers</Btn>}
            </div>
            <ExhibitViewer artifacts={pbq.artifacts} active={exhibit} onActive={setExhibit} marks={st.marks} fontStep={settings.fontStep} onFont={(n) => setSettings({ fontStep: n })} wrap={settings.wrap} onWrap={(w) => setSettings({ wrap: w })} lineNumbers allowFilter={false} highlight={hl} attribution={pbq.attribution} />
          </div>
        </section>
      </div>
      {report && <ReportDialog code={pbq.code} category={report.category} task={pbq.tasks[report.taskIdx]} answer={answerText(pbq.tasks[report.taskIdx], st.answers[pbq.tasks[report.taskIdx].id])} onClose={() => setReport(null)} onSaved={() => { const id = `${view}-${pbq.tasks[report.taskIdx].id}`; setReport(null); setReported((r) => new Set(r).add(id)); }} />}
    </div>
  );
}

function SuggestionBox({ s, onTry }: { s: { kind: 'up' | 'down'; level: Level }; onTry: (l: Level) => void }) {
  const [hidden, setHidden] = useState(false);
  if (hidden) return null;
  return (
    <div className="mt-3 flex flex-wrap items-center gap-2 rounded-xl border border-sky/40 bg-sky/5 p-2 text-sm">
      <span>{s.kind === 'up' ? 'Two strong results in a row at this level.' : 'Two tough results in a row at this level.'} Try {DIFFICULTY[s.level].label}?</span>
      <Btn onClick={() => onTry(s.level)}>Try {DIFFICULTY[s.level].label}</Btn>
      <Btn kind="ghost" onClick={() => setHidden(true)}>Dismiss</Btn>
    </div>
  );
}

function SessionReview() {
  const weak = weakestTopics(readSlot(kv, AGGREGATES));
  const concepts = weakConcepts(readSlot(kv, CONCEPT_SLOT), 3).map((c) => conceptCard(c.id)).filter((c) => !!c);
  if (!weak.length) return null;
  return (
    <div className="mt-3 rounded-xl border border-amber/40 bg-amber/5 p-2 text-sm">
      <p><b>Session check-in:</b> your weakest topics so far are {weak.map((w) => `${topicInfo(w.topic).name} (${pctText(w.mean)})`).join(' and ')}.</p>
      {concepts.length > 0 && <ul className="ml-5 mt-1 list-disc">{concepts.map((c) => <li key={c!.id}><b>{c!.title}:</b> {c!.body}</li>)}</ul>}
    </div>
  );
}

function ReportDialog({ code, category, task, answer, onClose, onSaved }: { code: string; category: FlagCategory; task: import('../../../shared/pbq/types').Task; answer: string; onClose: () => void; onSaved: () => void }) {
  const [note, setNote] = useState('');
  const save = () => {
    addFlag(kv, { id: uid('flag'), at: now(), code, taskId: task.id, taskText: task.prompt, answer, key: answerText(task, task.key), note, category, content: contentVersion(code) });
    onSaved();
  };
  return (
    <Modal title={category === 'inaccuracy' ? 'Report inaccuracy' : 'Report a bad question'} onClose={onClose}>
      <p className="mb-2 text-sm text-muted">{category === 'inaccuracy'
        ? 'For a technical or factual error: a wrong event ID, port, ATT&CK mapping, tool format or explanation. Say what is wrong and, if you can, which official source says otherwise.'
        : 'For a task that is unclear, unfair, has more than one defensible answer, or a wrong key.'} Saved on this device only ({FLAG_CATEGORY_LABEL[category]}, content version {contentVersion(code) || 'unknown'}). Download reported items from History to hand them to a maintainer.</p>
      <label className="block text-sm">What is wrong?
        <textarea value={note} maxLength={NOTE_MAX} onChange={(e) => setNote(e.target.value)} rows={4} className="mt-1 w-full rounded-lg border border-line2 bg-bg2 p-2 text-base text-fg" />
      </label>
      <p className="text-xs text-muted">{note.length}/{NOTE_MAX}</p>
      <div className="mt-3 flex justify-end gap-2"><Btn onClick={onClose}>Cancel</Btn><Btn kind="primary" onClick={save}>Save report</Btn></div>
    </Modal>
  );
}
