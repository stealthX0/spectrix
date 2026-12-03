/**
 * Review aid for the answer-key ambiguity audit. For one template it generates N seeds per level and prints, per task,
 * every distinct prompt, option and key wording (numbers, hosts, IPs and names masked so variants collapse), with the
 * explanation given for each option. A reviewer can then judge every option once instead of reading every PBQ.
 *
 *   npx tsx scripts/pbq-review.ts <templateId> [--seeds 50] [--show seed/level]
 *   --show 7/2 prints that full PBQ (exhibits, tasks, keys, explanations, walkthrough) instead.
 */
import { LEVELS } from '../shared/pbq/difficulty';
import { generate } from '../shared/pbq/generate';
import { TOPIC_LOADERS } from '../shared/pbq/registry';
import { TOPIC_IDS } from '../shared/pbq/topics';
import type { GeneratedPbq, Level } from '../shared/pbq/types';

const args = process.argv.slice(2);
const flag = (n: string) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : undefined; };
const id = args[0];
const tpl = (await Promise.all(TOPIC_IDS.map((t) => TOPIC_LOADERS[t]()))).flatMap((m) => m.templates).find((t) => t.id === id);
if (!tpl) { console.error(`unknown template ${id}`); process.exit(2); }

const mask = (s: string) => s
  .replace(/(?<![\d.])(\d{1,3}\.){3}\d{1,3}(\/\d+)?/g, '<ip>')
  .replace(/\b[A-Z][A-Z0-9]*(-[A-Z0-9]+)*-[A-Z]*\d[A-Z0-9]*\b/g, '<id>')
  .replace(/\b[a-z]+\.[a-z]+\b(?!\.)/g, (m) => (/\.(test|example|invalid|exe|dll|com|net|org)$/.test(m) ? m : '<user>'))
  .replace(/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})?/g, '<ts>')
  .replace(/\b\d{2}:\d{2}(:\d{2})?\b/g, '<hh:mm>')
  .replace(/\b\d+\b/g, '#');

function show(p: GeneratedPbq) {
  console.log(`# ${p.code} — ${p.title}\n${p.intro}\n${p.context}\nvariant ${p.variant}\n`);
  for (const a of p.artifacts) { console.log(`## Exhibit ${a.id}: ${a.title}${a.source ? ` [${a.source}]` : ''}`); a.lines.forEach((l, i) => console.log(`${String(i + 1).padStart(2)}  ${l}`)); console.log(); }
  for (const t of p.tasks) {
    console.log(`## Task ${t.id} (${t.type}, concept ${t.concept}${t.rules ? `, rules ${t.rules.join(',')}` : ''})\n${t.prompt}`);
    for (const r of t.rows ?? []) console.log(`  row ${r.id}: ${r.label} -> key ${t.key.rows?.[r.id]} | ${t.explanations[r.id]}`);
    for (const o of t.options) console.log(`  ${(t.key.ids ?? []).includes(o.id) ? '*' : ' '} ${o.id}: ${o.text}${t.rows ? '' : ` | ${t.explanations[o.id]}`}`);
    if (t.key.text) console.log(`  key text: ${t.key.text} | ${t.explanations.answer}`);
    if (t.type === 'order') console.log(`  key order: ${t.key.ids?.join(' > ')}`);
    console.log(`  reason: ${t.reason}\n  hints: ${t.hints.join(' / ')}\n  evidence: ${t.evidenceRefs.map((e) => `${e.artifactId}:${e.lines.join(',')}`).join(' ')}\n`);
  }
  console.log('## Walkthrough'); p.walkthrough.forEach((w, i) => console.log(`${i + 1}. ${w.text}`));
}

const s = flag('--show');
if (s) {
  const [seed, level] = s.split('/').map(Number);
  show(generate([tpl], seed, level as Level));
} else {
  const n = Number(flag('--seeds') ?? 50);
  interface Seen { prompts: Set<string>; opts: Map<string, { key: number; total: number; why: Set<string> }>; rows: Map<string, Set<string>>; count: number; levels: Set<number> }
  const tasks = new Map<string, Seen>();
  const variants = new Map<string, number>();
  for (const level of LEVELS) for (let seed = 1; seed <= n; seed++) {
    const p = generate([tpl], seed, level);
    variants.set(p.variant, (variants.get(p.variant) ?? 0) + 1);
    for (const t of p.tasks) {
      const e = tasks.get(t.id) ?? { prompts: new Set(), opts: new Map(), rows: new Map(), count: 0, levels: new Set() };
      e.count++; e.levels.add(level); e.prompts.add(mask(t.prompt));
      const keyIds = new Set([...(t.key.ids ?? []), ...Object.values(t.key.rows ?? {})]);
      for (const o of t.options) {
        const k = mask(o.text);
        const x = e.opts.get(k) ?? { key: 0, total: 0, why: new Set() };
        x.total++; if (keyIds.has(o.id) && !t.rows) x.key++;
        if (!t.rows && t.explanations[o.id]) x.why.add(mask(t.explanations[o.id]));
        e.opts.set(k, x);
      }
      for (const r of t.rows ?? []) {
        const k = `${mask(r.label)} -> ${t.options.find((o) => o.id === t.key.rows?.[r.id])?.text}`;
        (e.rows.get(k) ?? e.rows.set(k, new Set()).get(k)!).add(mask(t.explanations[r.id] ?? ''));
      }
      tasks.set(t.id, e);
    }
  }
  console.log(`# ${tpl.id}@${tpl.version}: ${n} seeds × 3 levels\nvariants: ${[...variants].map(([v, c]) => `${v}×${c}`).join(', ')}\n`);
  for (const [tid, e] of tasks) {
    console.log(`## ${tid} (shown in ${e.count} PBQs, levels ${[...e.levels].join(',')})`);
    for (const p of e.prompts) console.log(`  prompt: ${p}`);
    for (const [o, x] of e.opts) console.log(`  [${x.key ? `key ${x.key}/${x.total}` : `0/${x.total}`}] ${o}${x.why.size ? `\n      why: ${[...x.why].slice(0, 3).join(' || ')}` : ''}`);
    for (const [r, w] of e.rows) console.log(`  row: ${r}\n      why: ${[...w].slice(0, 2).join(' || ')}`);
    console.log();
  }
}
