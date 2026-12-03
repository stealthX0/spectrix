/** Plain-text and Markdown debriefs and flagged-item exports (pure). */
import { conceptCard } from './concepts';
import { contentVersion, FLAG_CATEGORY_LABEL, type FlagReport } from './lists';
import { pctText, type PbqScore } from './scoring';
import { topicInfo } from './topics';
import type { Answer, GeneratedPbq, SegmentMeta, Task, TopicId } from './types';

export function answerText(t: Task, a: Answer | undefined): string {
  const opt = (id: string) => t.options.find((o) => o.id === id)?.text ?? id;
  if (t.type === 'dropdown' || t.type === 'match') {
    return (t.rows ?? []).map((r) => `${r.label} -> ${a?.rows?.[r.id] ? opt(a.rows[r.id]) : '(none)'}`).join('; ');
  }
  if (t.type === 'terminal') return a?.text?.trim() ? a.text.trim() : '(not answered)';
  if (!a?.ids?.length) return '(not answered)';
  return a.ids.map(opt).join(t.type === 'order' ? ' > ' : ', ');
}

/**
 * The debrief's verdict line for a segment (review 3): a benign alert is explained as a closed false positive, a messy
 * L3 scenario names what made it messy. Undefined for an ordinary segment without a verdict.
 */
export function outcomeText(meta: SegmentMeta | undefined): string | undefined {
  if (!meta?.verdict) return undefined;
  const head = meta.outcome === 'benign'
    ? 'Outcome: benign. The alert fired on documented, approved activity; it is closed as a false positive with the reason recorded (BN-1) and the detection is tuned (BN-2), not escalated.'
    : meta.messy === 'gap' ? 'Outcome: malicious, with a collection gap. Part of the timeline cannot be seen in the evidence (AN-1).'
      : meta.messy === 'two-explanations' ? 'Outcome: malicious. Two explanations fitted the evidence; the stated assumption or the distinguishing evidence decides (AN-3).'
        : meta.messy === 'ambiguous' ? 'Outcome: malicious, with ambiguous evidence. The best-supported conclusion and its confidence follow AN-3 and AN-4.'
          : 'Outcome: malicious.';
  return `${head} ${meta.verdict}`;
}

export function debriefMarkdown(pbqs: readonly GeneratedPbq[], scores: readonly PbqScore[], answers: readonly Record<string, Answer>[], md = true): string {
  const h = (n: number, s: string) => (md ? `${'#'.repeat(n)} ${s}` : s.toUpperCase());
  const out: string[] = [];
  const total = scores.reduce((s, x) => s + x.earned, 0) / Math.max(1e-9, scores.reduce((s, x) => s + x.possible, 0));
  out.push(h(1, `PBQ debrief: ${pctText(total)}`), '', 'Unofficial practice material; scores do not predict a real exam result.', '');
  pbqs.forEach((p, i) => {
    out.push(h(2, `${pbqs.length > 1 ? `PBQ ${i + 1}: ` : ''}${p.title} (${pctText(scores[i].pct)})`), `Code: ${p.code}`, '');
    for (const m of p.metas) { const o = outcomeText(m); if (o) out.push(o, ''); }
    p.tasks.forEach((t, j) => {
      const s = scores[i].tasks[j];
      out.push(h(3, `Task ${j + 1} (${pctText(s.fraction)}${s.hintsUsed ? `, ${s.hintsUsed} hint${s.hintsUsed > 1 ? 's' : ''}` : ''}): ${t.prompt}`));
      // List items, so Markdown viewers keep one line per field instead of merging them into a paragraph.
      const li = (s: string) => (md ? `- ${s}` : s);
      out.push(li(`Your answer: ${answerText(t, answers[i][t.id])}`), li(`Correct: ${answerText(t, t.key)}`), li(`Why: ${t.reason}`), li(`Takeaway: ${t.takeaway}`));
      out.push(li(`Topic: ${topicInfo(t.topic as TopicId).name} | Domain: ${t.domain}`));
      if (!s.correct) { const c = conceptCard(t.concept); if (c) out.push(li(`Review: ${c.title}. ${c.body}`)); }
      out.push('');
    });
    out.push(h(3, 'Analyst walkthrough'), ...p.walkthrough.map((w, k) => `${k + 1}. ${w.text}`), '');
  });
  return out.join('\n');
}

export function flagsMarkdown(flags: readonly FlagReport[]): string {
  const out = ['# Reported PBQ questions', '', 'Each entry names the code that regenerates the PBQ exactly (see docs/pbq-maintenance.md).', ''];
  // The note is free text: quote every line so it cannot add headings or break the list.
  const note = (s: string) => (s.trim() ? s.split(/\r?\n/).map((l) => `> ${l}`).join('\n') : '> (none)');
  for (const f of flags) out.push(`## ${f.code} / ${f.taskId}`, '', `- Category: ${FLAG_CATEGORY_LABEL[f.category] ?? 'Bad question'}`, `- Content version: ${f.content || contentVersion(f.code) || 'unknown'}`, `- Task: ${f.taskText}`, `- My answer: ${f.answer}`, `- Key: ${f.key}`, '', 'Note:', '', note(f.note), '');
  return out.join('\n');
}
