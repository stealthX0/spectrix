/** PBQ home: resume card, topic cards, mode/difficulty, sample, code entry, first-run notes. */
import { useMemo, useState } from 'react';
import { parseCode } from '../../../shared/pbq/code';
import { DIFFICULTY, LEVELS } from '../../../shared/pbq/difficulty';
import { MODES } from '../../../shared/pbq/params';
import { availableTopics, manifestFor, validChains } from '../../../shared/pbq/registry';
import type { Settings } from '../../../shared/pbq/lists';
import type { Draft } from '../../../shared/pbq/run';
import { DISCLAIMER, TOPICS } from '../../../shared/pbq/topics';
import type { Level, Mode, TopicId } from '../../../shared/pbq/types';
import { Link } from '../../lib/router';
import { HowToDialog } from './HowTo';
import { Btn, MODE_LABEL } from './ui';
import type { StartSpec } from './useLab';

interface Props {
  settings: Settings; setSettings: (s: Partial<Settings>) => void; draft: Draft | null; draftTopic: string; onResume: () => void; onDiscard: () => void;
  onStart: (s: StartSpec) => void; onHistory: () => void; onSettings: () => void; onNewSession: () => void; nowMs: number;
}

const age = (ms: number) => (ms < 3600_000 ? `${Math.max(1, Math.round(ms / 60_000))} min ago` : `${Math.round(ms / 3600_000)} h ago`);

export function Landing(p: Props) {
  const [code, setCode] = useState('');
  const [codeErr, setCodeErr] = useState('');
  const [howTo, setHowTo] = useState(false);
  const available = availableTopics();
  const chains = useMemo(() => validChains(), []);
  const mode = p.settings.mode;
  const level = p.settings.level;
  const examMode: Mode = mode === 'mock' ? 'exam' : mode;
  const startTopic = (topic: TopicId) => p.onStart({ kind: 'topic', topic, mode: examMode, level });
  const submitCode = () => {
    const r = parseCode(code);
    if (!r.ok) { setCodeErr(r.error); return; }
    setCodeErr('');
    p.onStart({ kind: 'code', code: code.trim(), mode: examMode, replay: false });
  };
  return (
    <div>
      <h1 tabIndex={-1} className="text-2xl font-semibold outline-none">CySA+ PBQ Lab</h1>
      <p className="mt-1 max-w-3xl text-muted">Performance-based practice questions generated in your browser from templates. Every PBQ is built from a seed, so a code reproduces it exactly. Unofficial practice: scores do not predict the real exam.</p>
      <Btn kind="ghost" className="mt-1" onClick={() => setHowTo(true)}>How to use this lab</Btn>
      {howTo && <HowToDialog onClose={() => setHowTo(false)} />}
      {!p.settings.introSeen && (
        <div className="mt-3 rounded-2xl border border-teal/40 bg-teal/5 p-3 text-sm">
          <p><b>How this works:</b> there are no timers; nothing leaves your browser (no AI, no network calls); progress is stored on this device only.
            The &ldquo;Reporting and Communication&rdquo; domain is intentionally out of scope: PBQs cover Security Operations, Vulnerability Management, and Incident Response and Management.</p>
          <Btn kind="ghost" className="mt-1" onClick={() => p.setSettings({ introSeen: true })}>Got it</Btn>
        </div>
      )}
      {p.draft && (
        <section aria-labelledby="pbq-resume-h" className="mt-4 rounded-2xl border border-amber/40 bg-amber/5 p-4">
          <h2 id="pbq-resume-h" className="font-semibold">Resume your unfinished PBQ</h2>
          <p className="text-sm text-muted">{p.draftTopic} · {MODE_LABEL[p.draft.run.mode]} · {DIFFICULTY[p.draft.run.level].label} · {p.draft.run.states.reduce((s, x) => s + Object.keys(x.answers).length, 0)} answers · saved {age(p.nowMs - p.draft.savedAt)}</p>
          <div className="mt-2 flex flex-wrap gap-2"><Btn kind="primary" onClick={p.onResume}>Resume</Btn><Btn kind="danger" onClick={p.onDiscard}>Discard</Btn></div>
        </section>
      )}
      <section aria-labelledby="pbq-settings-h" className="mt-4 flex flex-wrap items-end gap-4">
        <h2 id="pbq-settings-h" className="sr-only">Mode and difficulty</h2>
        <fieldset>
          <legend className="mb-1 text-sm font-semibold">Mode</legend>
          <div className="flex flex-wrap gap-1">
            {MODES.map((m) => <Btn key={m} kind={mode === m ? 'primary' : 'secondary'} aria-pressed={mode === m} disabled={m === 'mock' && available.length < 3} onClick={() => p.setSettings({ mode: m })}>{MODE_LABEL[m]}</Btn>)}
          </div>
        </fieldset>
        <fieldset>
          <legend className="mb-1 text-sm font-semibold">Difficulty</legend>
          <div className="flex flex-wrap gap-1">
            {LEVELS.map((l) => <Btn key={l} kind={level === l ? 'primary' : 'secondary'} aria-pressed={level === l} onClick={() => p.setSettings({ level: l as Level })}>{DIFFICULTY[l].label}</Btn>)}
          </div>
        </fieldset>
        <div className="flex flex-wrap gap-2">
          <Btn onClick={() => p.onStart({ kind: 'sample' })}>Try a sample</Btn>
          <Btn onClick={p.onHistory}>History</Btn>
          <Btn onClick={p.onSettings}>Settings</Btn>
          <Btn kind="ghost" onClick={p.onNewSession}>New session</Btn>
        </div>
      </section>
      <p className="mt-2 text-sm text-muted">
        {mode === 'practice' && 'Practice: hints (each costs 10% of the task), a line filter on exhibits, and feedback after you submit.'}
        {mode === 'exam' && 'Exam: no hints or filter, a question navigator and a review screen; feedback only after you submit.'}
        {mode === 'mock' && 'Mock exam: 3 to 5 PBQs from at least 3 topics back to back under exam rules, with one combined debrief.'}
        {' '}{DIFFICULTY[level].label}: practice target about {DIFFICULTY[level].targetMinutes.join('-')} minutes (not a time limit; nothing is timed on screen).
      </p>
      {mode === 'mock' ? (
        <div className="mt-4"><Btn kind="primary" disabled={available.length < 3} onClick={() => p.onStart({ kind: 'mock', level })}>Start mock exam</Btn></div>
      ) : (
        <section aria-labelledby="pbq-topics-h" className="mt-4">
          <h2 id="pbq-topics-h" className="mb-2 text-lg font-semibold">Topics</h2>
          <ul className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
            {TOPICS.map((t) => {
              const n = manifestFor(t.id).length;
              return (
                <li key={t.id}>
                  <button type="button" disabled={!n} onClick={() => startTopic(t.id)} className="flex min-h-16 w-full touch-manipulation flex-col items-start rounded-2xl border border-line bg-panel/60 p-3 text-left hover:border-teal/40 disabled:cursor-not-allowed disabled:opacity-60">
                    <span className="font-semibold">{t.n}. {t.name}</span>
                    <span className="text-xs text-muted">{t.domain} · {n ? `${n} template${n > 1 ? 's' : ''}` : 'Coming soon'}</span>
                  </button>
                </li>
              );
            })}
            <li>
              <button type="button" disabled={!chains.length} onClick={() => p.onStart({ kind: 'mixed', mode: examMode, level })} className="flex min-h-16 w-full touch-manipulation flex-col items-start rounded-2xl border border-line bg-panel/60 p-3 text-left hover:border-teal/40 disabled:cursor-not-allowed disabled:opacity-60">
                <span className="font-semibold">Mixed: one story across 2-3 topics</span>
                <span className="text-xs text-muted">{chains.length ? `${chains.length} valid chains` : 'Coming soon: needs topics that share a story'}</span>
              </button>
            </li>
          </ul>
        </section>
      )}
      <section aria-labelledby="pbq-code-h" className="mt-5 max-w-xl">
        <h2 id="pbq-code-h" className="text-sm font-semibold">Have a code?</h2>
        <form className="mt-1 flex gap-2" onSubmit={(e) => { e.preventDefault(); submitCode(); }}>
          <label className="flex-1"><span className="sr-only">PBQ code</span>
            <input value={code} onChange={(e) => setCode(e.target.value)} placeholder="template@1/12345/2" autoComplete="off" spellCheck={false} className="min-h-11 w-full rounded-lg border border-line2 bg-bg2 px-3 font-mono text-base text-fg" aria-invalid={!!codeErr} aria-describedby="pbq-code-err" />
          </label>
          <Btn type="submit" kind="primary">Load</Btn>
        </form>
        <p id="pbq-code-err" role="alert" className="mt-1 text-sm text-rose">{codeErr}</p>
      </section>
      <p className="mt-4 text-sm text-muted">Prefer single-answer questions? <Link to="/cysa" className="text-teal underline">CySA+ Study</Link> has domain quizzes and practice tests.</p>
      <p className="mt-6 text-xs text-faint">{DISCLAIMER}</p>
    </div>
  );
}
