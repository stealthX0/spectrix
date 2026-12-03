/**
 * Review aid for the independent audit. Renders generated PBQs as Markdown with exhibits and tasks first and the key,
 * reasons and explanations after them (so a reviewer judges the task from the evidence before reading the author's
 * explanation), and picks review seeds by measurable signals.
 *
 *   npx tsx scripts/pbq-audit-render.ts pick <templateId> [--seeds 300]      seeds per variant and level, by signal
 *   npx tsx scripts/pbq-audit-render.ts show <templateId> <seed> <level> [--no-key]
 *   npx tsx scripts/pbq-audit-render.ts packet <file>                        render "templateId seed level note" lines
 *
 * Signal score = plausible distractors + evidence lines cited + planted false positives + exhibit lines / 10.
 */
import { readFileSync } from 'node:fs';
import { answerText } from '../shared/pbq/debriefText';
import { buildSegments, generate } from '../shared/pbq/generate';
import { TOPIC_LOADERS } from '../shared/pbq/registry';
import { TOPIC_IDS } from '../shared/pbq/topics';
import type { GeneratedPbq, Level, PbqTemplate } from '../shared/pbq/types';

const args = process.argv.slice(2);
const flag = (n: string) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : undefined; };
const all: PbqTemplate[] = (await Promise.all(TOPIC_IDS.map((t) => TOPIC_LOADERS[t]()))).flatMap((m) => m.templates);
const tplOf = (id: string) => { const t = all.find((x) => x.id === id); if (!t) throw new Error(`unknown template ${id}`); return t; };

export const FIXED_SEEDS = [1001, 2002, 3003];

export function signal(p: GeneratedPbq): number {
  const plausible = p.tasks.reduce((s, t) => s + (t.plausible?.length ?? 0), 0);
  const ev = p.tasks.reduce((s, t) => s + t.evidenceRefs.reduce((x, e) => x + e.lines.length, 0), 0);
  const fp = p.metas.reduce((s, m) => s + m.falsePositives, 0);
  const lines = p.artifacts.reduce((s, a) => s + a.lines.length, 0);
  return plausible + ev + fp + lines / 10;
}

export function render(tpl: PbqTemplate, seed: number, level: Level, opts: { key?: boolean; heading?: string; note?: string } = {}): string {
  const p = generate([tpl], seed, level);
  const variant = buildSegments([tpl], seed, level)[0].segment.variant;
  const out: string[] = [`${opts.heading ?? '###'} ${tpl.id}@${tpl.version} L${level} seed ${seed} (variant ${variant}): ${p.title}`, ''];
  if (opts.note) out.push(`**Doubt:** ${opts.note}`, '');
  out.push(`Code \`${p.code}\`. ${p.intro} ${p.context}`, '');
  for (const a of p.artifacts) out.push(`**Exhibit ${a.id}: ${a.title}**${a.source ? ` (${a.source})` : ''}`, '', '```text', ...a.lines.map((l, i) => `${String(i + 1).padStart(2)}  ${l}`), '```', '');
  p.tasks.forEach((t, i) => {
    out.push(`**Task ${i + 1}** (${t.type}, id ${t.id}${t.rules?.length ? `, rules ${t.rules.join(', ')}` : ''}): ${t.prompt}`, '');
    if (t.rows) out.push(...t.rows.map((r) => `- row: ${r.label}`), `- choices: ${t.options.map((o) => o.text).join(' / ')}`, '');
    else if (t.type === 'terminal') out.push(`- typed answer (${t.answerHint ?? ''})`, '');
    else out.push(...t.options.map((o) => `- ${o.text}`), '');
  });
  if (opts.key === false) return out.join('\n');
  out.push('**Key and explanations**', '');
  p.tasks.forEach((t, i) => {
    out.push(`- Task ${i + 1} key: ${answerText(t, t.key)}`, `  - Why: ${t.reason}`);
    for (const [k, v] of Object.entries(t.explanations)) out.push(`  - ${t.options.find((o) => o.id === k)?.text ?? t.rows?.find((r) => r.id === k)?.label ?? k}: ${v}`);
    out.push(`  - Hints: 1) ${t.hints[0]} 2) ${t.hints[1]}`, `  - Takeaway: ${t.takeaway}`, `  - Evidence: ${t.evidenceRefs.map((e) => `${e.artifactId}:${e.lines.join(',')}`).join(' ') || 'none'}`);
  });
  out.push('', '**Walkthrough**', '', ...p.walkthrough.map((w, i) => `${i + 1}. ${w.text}`), '');
  return out.join('\n');
}

/** Per level and variant: the highest-signal seed in 1..n, plus the fixed review seeds. */
export function pick(tpl: PbqTemplate, n = 300): { level: Level; variant: string; seed: number; score: number }[] {
  const best = new Map<string, { level: Level; variant: string; seed: number; score: number }>();
  for (const level of [1, 2, 3] as Level[]) for (let seed = 1; seed <= n; seed++) {
    const p = generate([tpl], seed, level);
    const variant = buildSegments([tpl], seed, level)[0].segment.variant;
    const k = `${level}|${variant}`;
    const score = signal(p);
    if (!best.has(k) || score > best.get(k)!.score) best.set(k, { level, variant, seed, score });
  }
  return [...best.values()].sort((a, b) => a.level - b.level || b.score - a.score);
}

if (args[0] === 'pick') {
  const tpl = tplOf(args[1]);
  for (const r of pick(tpl, Number(flag('--seeds') ?? 300))) console.log(`L${r.level} ${r.variant.padEnd(28)} seed ${r.seed} score ${r.score.toFixed(1)}`);
  for (const s of FIXED_SEEDS) for (const level of [1, 2, 3] as Level[]) console.log(`fixed L${level} seed ${s} variant ${buildSegments([tpl], s, level)[0].segment.variant} score ${signal(generate([tpl], s, level)).toFixed(1)}`);
} else if (args[0] === 'show') {
  console.log(render(tplOf(args[1]), Number(args[2]), Number(args[3]) as Level, { key: !args.includes('--no-key') }));
} else if (args[0] === 'packet') {
  for (const line of readFileSync(args[1], 'utf8').split('\n').filter((l) => l.trim() && !l.startsWith('#'))) {
    const [id, seed, level, ...note] = line.split(/\s+/);
    console.log(render(tplOf(id), Number(seed), Number(level) as Level, { heading: '###', note: note.join(' ') || undefined }));
  }
}
