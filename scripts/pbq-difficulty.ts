/**
 * Difficulty review (review 3): cross-task leaks, blind-heuristic scores and structure per template and level.
 * Writes the difficulty-current section of docs/pbq-reports.md, or a standalone file with --out.
 *   npx tsx scripts/pbq-difficulty.ts [--seeds 40] [--out path] [--label "Baseline"]
 */
import { writeFileSync } from 'node:fs';
import { REPORTS_DOC, writeReportSection } from './pbq-report-doc';
import { blindScores, crossTaskLeakProblems, HEURISTICS, structureOf, structureProblems, type Heuristic } from '../shared/pbq/audit/difficulty';
import { DIFFICULTY, LEVELS } from '../shared/pbq/difficulty';
import { assemble, buildSegments } from '../shared/pbq/generate';
import { TOPIC_LOADERS } from '../shared/pbq/registry';
import { TOPIC_IDS } from '../shared/pbq/topics';
import type { Level, PbqTemplate } from '../shared/pbq/types';

const args = process.argv.slice(2);
const arg = (k: string, d: string) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const N = Number(arg('--seeds', '40'));
const OUT = arg('--out', '');
const LABEL = arg('--label', 'Current');
const templates: PbqTemplate[] = (await Promise.all(TOPIC_IDS.map((t) => TOPIC_LOADERS[t]()))).flatMap((m) => m.templates);

const avg = (xs: number[]) => (xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : 0);
const pc = (x: number) => `${Math.round(x * 100)}%`;
const f1 = (x: number) => x.toFixed(1);

interface Row {
  id: string; level: Level; review3: boolean; leakSeg: number; leakShown: number; examples: string[];
  blind: number; bestH: Heuristic; oracle: number; random: number; perH: Record<Heuristic, number>;
  exhibits: number; maxLines: number; signal: number; correlation: number; reference: number; hasRef: number; options: number;
  variants: number; structures: number; meets: number; gaps: string[];
  benign: number; messy: number; messyKinds: string[];
}

const GAPS: [RegExp, string][] = [
  [/exhibits \(need/, 'fewer exhibits than the target'], [/no reference exhibit/, 'no reference exhibit'],
  [/tasks need two exhibits/, 'too few tasks that need two exhibits'], [/cite the reference/, 'too few tasks that use the reference exhibit'],
  [/longest log/, 'log length outside the target'], [/cited evidence/, 'logs are mostly signal'],
  [/options \(need/, 'too few options on a single-answer task'], [/near-miss/, 'too few near-miss distractors'],
];
const gapName = (x: string) => GAPS.find(([re]) => re.test(x))?.[1] ?? x;

const rows: Row[] = [];
for (const t of templates) for (const level of LEVELS) {
  let leakSeg = 0; let leakShown = 0; const examples = new Set<string>();
  const blinds: ReturnType<typeof blindScores>[] = [];
  const st: ReturnType<typeof structureOf>[] = [];
  const variants = new Set<string>(); const structures = new Set<string>();
  let benign = 0; let messy = 0; const messyKinds = new Set<string>();
  let meets = 0; const gaps = new Map<string, number>();
  for (let s = 1; s <= N; s++) {
    const built = buildSegments([t], s, level);
    const pbq = assemble(built, s, level);
    const all = crossTaskLeakProblems(built[0].segment.tasks, built[0].segment.artifacts);
    if (all.length) leakSeg++;
    const shown = crossTaskLeakProblems(pbq.tasks, pbq.artifacts);
    if (shown.length) leakShown++;
    for (const x of all.slice(0, 2)) if (examples.size < 3) examples.add(x.replace(/"[^"]*"/g, '"…"'));
    blinds.push(blindScores(pbq));
    const sp = structureProblems(pbq, level);
    if (!sp.length) meets++;
    for (const x of sp) { const k = gapName(x); gaps.set(k, (gaps.get(k) ?? 0) + 1); }
    st.push(structureOf(pbq));
    variants.add(pbq.variant);
    const meta = pbq.metas[0];
    if (meta?.outcome === 'benign') benign++;
    if (meta?.messy) { messy++; messyKinds.add(meta.messy); }
    structures.add([...pbq.artifacts.map((a) => `${a.kind}:${a.source ?? ''}`), '|', ...built[0].segment.tasks.map((x) => x.id)].join(','));
  }
  const perH = Object.fromEntries(HEURISTICS.map((h) => [h, avg(blinds.map((b) => b.byHeuristic[h]))])) as Record<Heuristic, number>;
  const best = HEURISTICS.filter((h) => h !== 'random').map((h) => ({ h, v: perH[h] })).sort((a, b) => b.v - a.v)[0];
  rows.push({
    id: t.id, level, review3: !!t.review3, leakSeg: leakSeg / N, leakShown: leakShown / N, examples: [...examples],
    blind: best.v, bestH: best.h, oracle: avg(blinds.map((b) => b.oracle)), random: perH.random, perH,
    exhibits: avg(st.map((x) => x.exhibits)), maxLines: avg(st.map((x) => x.maxLines)), signal: avg(st.map((x) => x.signal)),
    correlation: avg(st.map((x) => x.correlation)), reference: avg(st.map((x) => x.reference)), hasRef: avg(st.map((x) => (x.hasReference ? 1 : 0))),
    options: avg(st.map((x) => x.options)), variants: variants.size, structures: structures.size,
    benign: benign / N, messy: messy / N, messyKinds: [...messyKinds].sort(),
    meets: meets / N, gaps: [...gaps].sort((a, b) => b[1] - a[1]).map(([k]) => k),
  });
}

const lvl = (l: Level) => rows.filter((r) => r.level === l);
const summary = LEVELS.map((l) => {
  const r = lvl(l);
  return `| L${l} | ${pc(avg(r.map((x) => x.leakShown)))} | ${pc(avg(r.map((x) => x.leakSeg)))} | ${pc(avg(r.map((x) => x.random)))} | ${pc(avg(r.map((x) => x.blind)))} | ${pc(avg(r.map((x) => x.oracle)))} | ${f1(avg(r.map((x) => x.exhibits)))} | ${r.filter((x) => x.exhibits < 3).length} | ${f1(avg(r.map((x) => x.maxLines)))} | ${pc(avg(r.map((x) => x.signal)))} | ${f1(avg(r.map((x) => x.correlation)))} | ${f1(avg(r.map((x) => x.reference)))} | ${f1(avg(r.map((x) => x.options)))} | ${pc(avg(r.map((x) => x.benign)))} | ${pc(avg(r.map((x) => x.messy)))} | ${r.filter((x) => x.messyKinds.length).length} | ${r.filter((x) => x.review3).length} |`;
});
const t3 = (r: Row) => (r.meets === 1 ? 'met' : `${pc(r.meets)} of PBQs`);
const perTemplate = rows.map((r) => `| ${r.id} | L${r.level} | ${pc(r.leakShown)} | ${pc(r.leakSeg)} | ${pc(r.random)} | ${pc(r.blind)} (${r.bestH}) | ${pc(r.oracle)} | ${f1(r.exhibits)} | ${pc(r.hasRef)} | ${f1(r.maxLines)} | ${pc(r.signal)} | ${f1(r.correlation)} | ${f1(r.reference)} | ${f1(r.options)} | ${r.variants} | ${r.structures} | ${pc(r.benign)} | ${r.messyKinds.join(', ') || '-'} (${pc(r.messy)}) | ${t3(r)} |`);
const heur = LEVELS.map((l) => `| L${l} | ${HEURISTICS.map((h) => pc(avg(lvl(l).map((x) => x.perH[h])))).join(' | ')} |`);
const leakEx = rows.filter((r) => r.level === 2 && r.examples.length).map((r) => `- **${r.id}**: ${r.examples.join('; ')}`);
const knobs = LEVELS.map((l) => { const k = DIFFICULTY[l]; return `| L${l} | ${k.tasks.join('-')} | ${k.targets.logLines.join('-')} | ${k.plausibleMin} |`; });

const md = `# PBQ difficulty review: ${LABEL}

Generated by \`npx tsx scripts/pbq-difficulty.ts --seeds ${N}\` (${N} seeds per template and level, single-template PBQs).
Checks are in \`shared/pbq/audit/difficulty.ts\`.

## What is measured

- **Leak (shown)**: share of PBQs where one shown task's prompt or options reveal another shown task's answer (a value
  only the key carries appears in a later prompt, or in a later task's options with none of the distractors).
  **Leak (any)**: the same over every task the template builds (a PBQ shows a seeded sample of them).
- **Blind best**: the points a single test-taking trick earns, picking from the wording of the choices and at most a
  surface look at the exhibits (no analysis). Tricks: ${HEURISTICS.filter((h) => h !== 'random').join(', ')}.
  **Oracle**: the best trick chosen per task (an upper bound no test-taker has). **Random**: guessing.
- **Exhibits**, **longest log** (data lines), **signal** (share of log/table lines cited as evidence by the shown
  tasks; lower means more filtering), **correlation** (tasks per PBQ whose evidence spans two or more exhibits),
  **reference** (tasks per PBQ whose evidence cites a reference exhibit: inventory, approved tooling, allow-list,
  baseline, change record), **options** (average choices on choice tasks), **variants** (distinct variant labels over the
  seeds) and **structures** (distinct exhibit-kind and task-set combinations over the seeds).
- **Benign share**: PBQs whose whole alert is approved activity (closed as a false positive, \`SegmentMeta.outcome\`).
  **Messy**: PBQs showing a messy L3 scenario (\`SegmentMeta.messy\`: ambiguous evidence, a collection gap, two
  explanations settled by a stated assumption, or a benign alert) and the distinct kinds seen per template.

## Summary by level

| Level | Leak (shown) | Leak (any) | Random | Blind best | Oracle | Exhibits | Templates < 3 exhibits | Longest log | Signal | Correlation | Reference | Options | Benign share | Messy share | Templates with messy variants | Templates with review3 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
${summary.join('\n')}

Score by trick (points-weighted average over templates):

| Level | ${HEURISTICS.join(' | ')} |
|---|${HEURISTICS.map(() => '---').join('|')}|
${heur.join('\n')}

Current knobs: | Level | Tasks | Log lines (target) | Plausible min |
|---|---|---|---|
${knobs.join('\n')}

## Leak examples (L2, values elided)

${leakEx.join('\n') || 'None.'}

## Review-3 gaps (L2, most common first)

What each template still misses against the review-3 targets (\`structureProblems\`); Phase 2 retrofits these.

${rows.filter((r) => r.level === 2).map((r) => `- **${r.id}**: ${r.gaps.join('; ') || 'none'}`).join('\n')}

## Per template

| Template | Level | Leak (shown) | Leak (any) | Random | Blind best (trick) | Oracle | Exhibits | Has reference | Longest log | Signal | Correlation | Reference | Options | Variants | Structures | Benign | Messy kinds (share) | Review-3 targets |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
${perTemplate.join('\n')}
`;
if (OUT) writeFileSync(OUT, md); else writeReportSection('difficulty-current', md);
console.log(`wrote ${OUT || REPORTS_DOC}`);
for (const s of summary) console.log(s);
