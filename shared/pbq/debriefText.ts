/** Plain-text and Markdown debriefs and flagged-item exports (pure). */
import { conceptCard } from './concepts';
import type { FlagReport } from './lists';
import { pctText, type PbqScore } from './scoring';
import { topicInfo } from './topics';
import type { Answer, GeneratedPbq, Task, TopicId } from './types';

export function answerText(t: Task, a: Answer | undefined): string {
  const opt = (id: string) => t.options.find((o) => o.id === id)?.text ?? id;
  if (t.type === 'dropdown' || t.type === 'match') {
    return (t.rows ?? []).map((r) => `${r.label} -> ${a?.rows?.[r.id] ? opt(a.rows[r.id]) : '(none)'}`).join('; ');
  }
  if (t.type === 'terminal') return a?.text?.trim() ? a.text.trim() : '(not answered)';
  if (!a?.ids?.length) return '(not answered)';
  return a.ids.map(opt).join(t.type === 'order' ? ' > ' : ', ');
}

export function debriefMarkdown(pbqs: readonly GeneratedPbq[], scores: readonly PbqScore[], answers: readonly Record<string, Answer>[], md = true): string {
  const h = (n: number, s: string) => (md ? `${'#'.repeat(n)} ${s}` : s.toUpperCase());
  const out: string[] = [];
  const total = scores.reduce((s, x) => s + x.earned, 0) / Math.max(1e-9, scores.reduce((s, x) => s + x.possible, 0));
  out.push(h(1, `PBQ debrief: ${pctText(total)}`), '', 'Unofficial practice material; scores do not predict a real exam result.', '');
  pbqs.forEach((p, i) => {
    out.push(h(2, `${pbqs.length > 1 ? `PBQ ${i + 1}: ` : ''}${p.title} (${pctText(scores[i].pct)})`), `Code: ${p.code}`, '');
    p.tasks.forEach((t, j) => {
      const s = scores[i].tasks[j];
      out.push(h(3, `Task ${j + 1} (${pctText(s.fraction)}${s.hintsUsed ? `, ${s.hintsUsed} hint${s.hintsUsed > 1 ? 's' : ''}` : ''}): ${t.prompt}`));
      out.push(`Your answer: ${answerText(t, answers[i][t.id])}`, `Correct: ${answerText(t, t.key)}`, `Why: ${t.reason}`, `Takeaway: ${t.takeaway}`);
      out.push(`Topic: ${topicInfo(t.topic as TopicId).name} | Domain: ${t.domain}`);
      if (!s.correct) { const c = conceptCard(t.concept); if (c) out.push(`Review: ${c.title}. ${c.body}`); }
      out.push('');
    });
    out.push(h(3, 'Analyst walkthrough'), ...p.walkthrough.map((w, k) => `${k + 1}. ${w.text}`), '');
  });
  return out.join('\n');
}

export function flagsMarkdown(flags: readonly FlagReport[]): string {
  const out = ['# Reported PBQ questions', '', 'Each entry names the code that regenerates the PBQ exactly (see docs/pbq-maintenance.md).', ''];
  for (const f of flags) out.push(`## ${f.code} / ${f.taskId}`, `Task: ${f.taskText}`, `My answer: ${f.answer}`, `Key: ${f.key}`, `Note: ${f.note || '(none)'}`, '');
  return out.join('\n');
}
