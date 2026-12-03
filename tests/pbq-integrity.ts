/**
 * Debrief integrity (independent audit, Part 1): for one generated PBQ, score and render the debrief with the correct
 * answers, all-wrong answers and partial answers, and check that the displayed correct answer is the key, that scores
 * are what the formulas give, and that submit and read-only behaviour is idempotent. Returns problems (empty = sound).
 * Used by tests/pbq-debrief.test.ts (bounded seeds) and scripts/pbq-audit-deep.ts (1,000 seeds).
 */
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { answerText, debriefMarkdown } from '../shared/pbq/debriefText';
import { generate } from '../shared/pbq/generate';
import { toPublicTask } from '../shared/pbq/public';
import { scorePbq } from '../shared/pbq/scoring';
import { initPbqState, pbqReducer, type PbqState } from '../shared/pbq/state';
import type { Answer, GeneratedPbq, Level, PbqTemplate, Task } from '../shared/pbq/types';
import { QuestionBody } from '../src/pages/pbq/Questions';

const near = (a: number, b: number) => Math.abs(a - b) < 1e-9;

/** An answer that scores 0 for this task (for every type). */
export function wrongAnswer(t: Task): Answer {
  const key = new Set(t.key.ids ?? []);
  switch (t.type) {
    case 'single': return { ids: [t.options.find((o) => !key.has(o.id))!.id] };
    case 'multi': case 'hotspot': return { ids: t.options.filter((o) => !key.has(o.id)).map((o) => o.id) };
    case 'order': return { ids: [...(t.key.ids ?? [])].reverse() };
    case 'terminal': return { text: `${t.key.text ?? ''}x9` };
    default: {
      const rows: Record<string, string> = {};
      for (const r of t.rows ?? []) rows[r.id] = t.options.find((o) => o.id !== t.key.rows?.[r.id])!.id;
      return { rows };
    }
  }
}

function play(pbq: GeneratedPbq, answers: Record<string, Answer>): PbqState {
  let s = initPbqState(pbq.code, 'exam', 'a1');
  for (const [taskId, answer] of Object.entries(answers)) s = pbqReducer(s, { type: 'answer', taskId, answer });
  return pbqReducer(s, { type: 'submit' });
}

/** Rendered feedback for one task with the given answer. */
function feedbackHtml(pbq: GeneratedPbq, t: Task, answer: Answer): string {
  return renderToStaticMarkup(createElement(QuestionBody, { task: toPublicTask(t), answer, onAnswer: () => undefined, disabled: true, feedback: { key: t.key, explanations: t.explanations }, exhibits: pbq.artifacts }));
}
const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#x27;');

export function debriefProblems(pbq: GeneratedPbq, opts: { render?: boolean } = {}): string[] {
  const p: string[] = [];
  const where = pbq.code;
  const key: Record<string, Answer> = Object.fromEntries(pbq.tasks.map((t) => [t.id, t.key]));
  const wrong: Record<string, Answer> = Object.fromEntries(pbq.tasks.map((t) => [t.id, wrongAnswer(t)]));
  const half = Math.ceil(pbq.tasks.length / 2);
  const partial: Record<string, Answer> = Object.fromEntries(pbq.tasks.slice(0, half).map((t) => [t.id, t.key]));

  // Scores: all correct = 100%, all wrong = 0%, first half correct and the rest unanswered = their share of points.
  const sc = scorePbq(pbq.tasks, play(pbq, key).answers, {}, 'exam');
  if (!near(sc.pct, 1) || sc.tasks.some((t) => !t.correct)) p.push(`${where}: the key does not score 100%`);
  const sw = scorePbq(pbq.tasks, play(pbq, wrong).answers, {}, 'exam');
  if (!near(sw.pct, 0) || sw.tasks.some((t) => t.fraction > 0)) p.push(`${where}: all-wrong answers score ${(sw.pct * 100).toFixed(1)}%, not 0%`);
  const sp = scorePbq(pbq.tasks, play(pbq, partial).answers, {}, 'exam');
  const want = pbq.tasks.slice(0, half).reduce((s, t) => s + t.points, 0) / pbq.tasks.reduce((s, t) => s + t.points, 0);
  if (!near(sp.pct, want)) p.push(`${where}: partial answers score ${sp.pct}, expected ${want}`);
  if (sp.tasks.slice(half).some((t) => t.answered)) p.push(`${where}: unanswered tasks counted as answered`);
  // Practice hints cost 10% each; exam mode ignores them.
  const hints = Object.fromEntries(pbq.tasks.map((t) => [t.id, 2]));
  if (!near(scorePbq(pbq.tasks, key, hints, 'practice').pct, 0.8)) p.push(`${where}: two hints per task do not cost 20%`);
  if (!near(scorePbq(pbq.tasks, key, hints, 'exam').pct, 1)) p.push(`${where}: hints cost points outside practice mode`);

  // Idempotent submit and read-only after submit: further answers, resets, hints and a second submit change nothing.
  const done = play(pbq, partial);
  let again = done;
  for (const t of pbq.tasks) {
    again = pbqReducer(again, { type: 'answer', taskId: t.id, answer: wrong[t.id] });
    again = pbqReducer(again, { type: 'reset', taskId: t.id });
    again = pbqReducer(again, { type: 'hint', taskId: t.id, max: 2 });
  }
  again = pbqReducer(again, { type: 'submit' });
  if (JSON.stringify(again.answers) !== JSON.stringify(done.answers) || JSON.stringify(again.hints) !== JSON.stringify(done.hints) || !again.submitted) p.push(`${where}: state changed after submit`);
  if (!near(scorePbq(pbq.tasks, again.answers, again.hints, 'exam').pct, sp.pct)) p.push(`${where}: score changed after a second submit`);

  // The debrief's "Correct:" line is the key, and "Your answer:" is what was answered.
  const md = debriefMarkdown([pbq], [sw], [wrong]);
  for (const t of pbq.tasks) {
    const correct = answerText(t, t.key);
    if (!md.includes(`- Correct: ${correct}\n`)) p.push(`${where}: debrief does not show the key of ${t.id} as "${correct.slice(0, 40)}"`);
    if (!md.includes(`- Your answer: ${answerText(t, wrong[t.id])}\n`)) p.push(`${where}: debrief does not show the answer given for ${t.id}`);
    if (t.type !== 'terminal' && t.type !== 'dropdown' && t.type !== 'match' && (t.key.ids ?? []).some((id) => !t.options.some((o) => o.id === id))) p.push(`${where}: key of ${t.id} names a missing option`);
  }

  // The rendered feedback marks exactly the key (choices) or names the key per row / for the typed answer.
  if (opts.render !== false) for (const t of pbq.tasks) {
    const html = feedbackHtml(pbq, t, wrong[t.id]);
    if (t.type === 'single' || t.type === 'multi') {
      const marked = (html.match(/Correct answer</g) ?? []).length;
      if (marked !== (t.key.ids ?? []).length) p.push(`${where}: feedback for ${t.id} marks ${marked} options as correct, key has ${(t.key.ids ?? []).length}`);
    } else if (t.type === 'dropdown' || t.type === 'match') {
      for (const r of t.rows ?? []) {
        const text = t.options.find((o) => o.id === t.key.rows?.[r.id])?.text ?? '?';
        if (!html.includes(esc(text))) p.push(`${where}: feedback for ${t.id} row ${r.id} does not name the key "${text}"`);
      }
    } else if (t.type === 'terminal') {
      if (!html.includes(`Correct answer: ${esc(t.key.text ?? '')}`)) p.push(`${where}: terminal feedback for ${t.id} does not show the key`);
    } else if (t.type === 'order') {
      const pos = (t.key.ids ?? []).map((id) => html.lastIndexOf(esc(t.options.find((o) => o.id === id)!.text)));
      if (!/Correct order/.test(html) || pos.some((x, i) => x < 0 || (i > 0 && x < pos[i - 1]))) p.push(`${where}: order feedback for ${t.id} does not list the key order`);
    }
  }
  return p;
}

export function debriefCheck(tpl: PbqTemplate, seed: number, level: Level, render = true): string[] {
  return debriefProblems(generate([tpl], seed, level), { render });
}
