/**
 * Developer check for one or more templates while retrofitting (review 3): runs the guard (selfCheck), the review-3
 * structure targets, reference ablation, leaks and the blind-trick average per level, and prints grouped findings.
 *   npx tsx scripts/pbq-check.ts siem-auth [--seeds 60]
 */
import { referenceAblationProblems } from '../shared/pbq/audit/ablation';
import { blindScores, heuristicFraction, HEURISTICS, structureOf, structureProblems } from '../shared/pbq/audit/difficulty';
import { benignTellProblems, type TellSample } from '../shared/pbq/audit/tells';
import { DIFFICULTY, LEVELS } from '../shared/pbq/difficulty';
import { assemble, buildSegments } from '../shared/pbq/generate';
import { selfCheck } from '../shared/pbq/guard';
import { TOPIC_LOADERS } from '../shared/pbq/registry';
import { TOPIC_IDS } from '../shared/pbq/topics';

const args = process.argv.slice(2);
const ids = args.filter((a) => !a.startsWith('--') && !/^\d+$/.test(a));
const si = args.indexOf('--seeds');
const N = si >= 0 ? Number(args[si + 1]) : 60;
const all = (await Promise.all(TOPIC_IDS.map((t) => TOPIC_LOADERS[t]()))).flatMap((m) => m.templates);
for (const t of all.filter((x) => ids.includes(x.id))) for (const level of LEVELS) {
  const found = new Map<string, { n: number; ex: string }>();
  const note = (p: string, seed: number) => { const k = p.replace(/"[^"]*"/g, '"…"').replace(/\d+/g, '#'); const e = found.get(k) ?? { n: 0, ex: `${seed}: ${p}` }; e.n++; found.set(k, e); };
  const blind: number[] = []; const best: Record<string, number> = {};
  const samples: TellSample[] = [];
  let lines = 0; let sig = 0; let opts = 0;
  const perTask = new Map<string, Record<string, number[]>>();
  for (let s = 1; s <= N; s++) {
    const { problems } = selfCheck([t], s, level);
    for (const p of problems) note(p, s);
    const built = buildSegments([t], s, level);
    const pbq = assemble(built, s, level);
    for (const p of structureProblems(pbq, level)) note(p, s);
    for (const p of referenceAblationProblems(t, built[0].segment, level)) note(p, s);
    const b = blindScores(pbq); blind.push(b.best.score); best[b.best.heuristic] = (best[b.best.heuristic] ?? 0) + 1;
    samples.push({ outcome: pbq.metas[0]?.outcome ?? 'malicious', pbq, built: built[0].segment.tasks.map((x) => x.id) });
    const exhibits = pbq.artifacts.flatMap((a) => [a.title, ...a.lines]).join('\n');
    const textOf = (x: typeof pbq.tasks[number]) => [x.prompt, ...x.options.map((o) => o.text), ...(x.rows ?? []).map((r) => r.label)].join('\n');
    for (const task of pbq.tasks) {
      const rec = perTask.get(task.id) ?? {};
      for (const h of HEURISTICS) (rec[h] ??= []).push(heuristicFraction(h, task, { exhibits, others: (x) => pbq.tasks.filter((y) => y !== x).map(textOf).join('\n') }));
      perTask.set(task.id, rec);
    }
    const st = structureOf(pbq); lines += st.maxLines; sig += st.signal; opts += st.options;
  }
  for (const p of benignTellProblems(samples)) note(p, 0);
  const avg = blind.reduce((a, b) => a + b, 0) / N;
  const benign = samples.filter((x) => x.outcome === 'benign').length;
  console.log(`\n${t.id} L${level}: blind ${(avg * 100).toFixed(0)}% (max ${((DIFFICULTY[level].targets.maxBlind ?? 1) * 100).toFixed(0)}) ${JSON.stringify(best)} lines ${(lines / N).toFixed(1)} signal ${((sig / N) * 100).toFixed(0)}% options ${(opts / N).toFixed(1)} benign ${benign}/${N}`);
  const mean = (xs: number[]) => xs.reduce((a, b) => a + b, 0) / xs.length;
  console.log('  per task (best trick): ' + [...perTask].map(([id, rec]) => { const b = Object.entries(rec).filter(([h]) => h !== 'random').map(([h, xs]) => [h, mean(xs)] as const).sort((a, c) => c[1] - a[1])[0]; return `${id} ${b[0]} ${(b[1] * 100).toFixed(0)}% (rnd ${(mean(rec.random) * 100).toFixed(0)})`; }).join('; '));
  for (const [k, v] of [...found].sort((a, b) => b[1].n - a[1].n).slice(0, 25)) console.log(`  ×${v.n} ${v.ex.slice(0, 220)}`);
}
