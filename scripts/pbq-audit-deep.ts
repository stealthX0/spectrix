/**
 * Deep PBQ audit (independent audit, Part 1). Not part of `npm test`; the default suite runs the same validators on
 * bounded seed counts. Runs, and fails (exit 1) with a report on any violation:
 *   1. the full runtime self-check (schema, prose, evidence, consistency, realism, time order, safety, independent
 *      solvers on the redacted view) on every template × level × N seeds (default 1,000);
 *   2. debrief integrity (correct, all-wrong and partial answers; displayed key; idempotent submit) on the same PBQs;
 *   3. every valid Mixed chain × level × seeds: self-check plus shared CoreFacts identifiers across segments;
 *   4. answer-leak statistics from the spec (single-select, 4+ options): the key is in one position, or is the unique
 *      longest option, at most 1/n + 0.15 of the time;
 *   5. mutation testing: at least 95% of load-bearing mutants caught per kind, and every corrupted key caught.
 *
 *   npm run audit:pbq:deep                                   1,000 seeds, 100 mutation seeds, writes the audit-deep section of docs/pbq-reports.md
 *   npm run audit:pbq:deep -- --seeds 200 --mutation-seeds 20 --template siem-auth --no-write
 */
import { writeReportSection } from './pbq-report-doc';
import { drawCoreFacts } from '../shared/pbq/core';
import { LEVELS } from '../shared/pbq/difficulty';
import { buildSegments, generate } from '../shared/pbq/generate';
import { selfCheck } from '../shared/pbq/guard';
import { TOPIC_LOADERS, validChains } from '../shared/pbq/registry';
import { createRng, deriveSeed } from '../shared/pbq/rng';
import { TOPIC_IDS } from '../shared/pbq/topics';
import type { GeneratedPbq, PbqTemplate } from '../shared/pbq/types';
import { debriefProblems } from '../tests/pbq-integrity';
import { MUTATIONS, mutationStats } from '../tests/pbq-mutants';

const args = process.argv.slice(2);
const flag = (n: string) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : undefined; };
const SEEDS = Number(flag('--seeds') ?? 1000);
const MUT_SEEDS = Number(flag('--mutation-seeds') ?? 100);
const only = flag('--template')?.split(',');
const write = !args.includes('--no-write') && !only;
const all: PbqTemplate[] = (await Promise.all(TOPIC_IDS.map((t) => TOPIC_LOADERS[t]()))).flatMap((m) => m.templates);
const templates = all.filter((t) => !only || only.includes(t.id));

const findings = new Map<string, { n: number; example: string }>();
const add = (section: string, code: string, problem: string) => {
  const k = `${section}|${code.split('/')[0]}|${problem.replace(/"[^"]*"/g, '"…"').replace(/\d+/g, '#')}`;
  const f = findings.get(k) ?? { n: 0, example: `${code}: ${problem}` };
  f.n++; findings.set(k, f);
};
const t0 = Date.now();
const log = (s: string) => console.log(`[${((Date.now() - t0) / 1000).toFixed(0)}s] ${s}`);

// 1-2 and 4: every template, level and seed.
let pbqs = 0;
const leak = new Map<string, { pos: number[]; longest: number; c: number; n: number }>();
for (const tpl of templates) {
  for (const level of LEVELS) for (let seed = 1; seed <= SEEDS; seed++) {
    const { pbq, problems } = selfCheck([tpl], seed, level);
    pbqs++;
    const code = pbq?.code ?? `${tpl.id}@${tpl.version}/${seed}/${level}`;
    for (const p of problems) add('self-check', code, p);
    if (!pbq) continue;
    // Rendering is the slow part of the debrief check: render every 5th PBQ, score all of them.
    for (const p of debriefProblems(pbq, { render: seed % 5 === 0 })) add('debrief', code, p);
    leakSample(tpl.id, generate([tpl], seed + level * 1_000_003, level));
  }
  log(`${tpl.id}@${tpl.version}: ${SEEDS * 3} PBQs checked`);
}

function leakSample(id: string, p: GeneratedPbq) {
  for (const t of p.tasks) {
    if (t.type !== 'single' || t.options.length < 4) continue;
    const k = `${id}/${t.id}`;
    const e = leak.get(k) ?? { pos: Array(t.options.length).fill(0), longest: 0, c: 0, n: t.options.length };
    const idx = t.options.findIndex((o) => o.id === t.key.ids![0]);
    e.pos[idx] = (e.pos[idx] ?? 0) + 1;
    const lens = t.options.map((o) => o.text.length);
    const max = Math.max(...lens);
    if (lens[idx] === max && lens.filter((l) => l === max).length === 1) e.longest++;
    e.c++;
    leak.set(k, e);
  }
}
const leakRows: string[] = [];
for (const [k, e] of leak) {
  if (e.c < 100) continue;
  const limit = 1 / e.n + 0.15;
  const maxPos = Math.max(...e.pos) / e.c;
  const longest = e.longest / e.c;
  if (maxPos > limit) add('answer-leak', k, `key in one position ${(maxPos * 100).toFixed(1)}% (limit ${(limit * 100).toFixed(1)}%)`);
  if (longest > limit) add('answer-leak', k, `key is the longest option ${(longest * 100).toFixed(1)}% (limit ${(limit * 100).toFixed(1)}%)`);
  leakRows.push(`| ${k} | ${e.c} | ${(maxPos * 100).toFixed(1)}% | ${(longest * 100).toFixed(1)}% | ${(limit * 100).toFixed(1)}% |`);
}
log(`answer-leak statistics over ${leak.size} tasks`);

// 3. Mixed chains.
let mixed = 0;
const chains = only ? [] : validChains();
const MIX_SEEDS = Math.max(20, Math.round(SEEDS / 5));
for (const chain of chains) {
  const tpls = chain.map((c) => all.find((t) => t.id === c.id)!);
  for (const level of LEVELS) for (let seed = 1; seed <= MIX_SEEDS; seed++) {
    const { pbq, problems } = selfCheck(tpls, seed, level);
    mixed++;
    const code = pbq?.code ?? `${chain.map((c) => c.id).join('+')}/${seed}/${level}`;
    for (const p of problems) add('mixed', code, p);
    const core = drawCoreFacts(createRng(deriveSeed(seed, 'core')));
    const segs = buildSegments(tpls, seed, level).map((b) => b.segment.artifacts.flatMap((a) => a.lines).join('\n'));
    const shared = [core.actorIp, core.c2Domain, core.users[0].name, core.users[0].host, core.users[0].ip, core.domain, core.dc.host];
    if (!shared.some((v) => segs.filter((s) => s.includes(v)).length >= 2)) add('mixed', code, 'no CoreFacts identifier is shared by two segments');
    if (pbq) for (const p of debriefProblems(pbq, { render: false })) add('mixed-debrief', code, p);
  }
}
log(`mixed chains: ${chains.length} chains, ${mixed} PBQs`);

// 5. Mutation testing.
const stats = mutationStats(templates, MUT_SEEDS);
const mutRows: string[] = [];
for (const k of MUTATIONS) {
  let a = 0; let c = 0; let b = 0; let bc = 0;
  for (const ss of stats.values()) { const s = ss.find((x) => x.kind === k)!; a += s.applied; c += s.caught; b += s.bearing; bc += s.bearingCaught; for (const m of s.misses.filter((x) => x.loadBearing).slice(0, 5)) add(`mutation-miss-${k}`, m.code, m.detail.slice(0, 120)); }
  if (k === 'key' && c < a) add('mutation', k, `${a - c} corrupted keys not caught`);
  if (b >= 20 && bc / b < 0.95) add('mutation', k, `load-bearing catch rate ${(100 * bc / b).toFixed(1)}% below 95%`);
  mutRows.push(`| ${k} | ${c}/${a} (${a ? ((100 * c) / a).toFixed(1) : '–'}%) | ${bc}/${b} (${b ? ((100 * bc) / b).toFixed(1) : '–'}%) |`);
}
log(`mutation testing: ${MUT_SEEDS} seeds × 3 levels × ${templates.length} templates`);

// Load-bearing misses are reported but only fail the run through the per-kind rate.
const failing = [...findings].filter(([k]) => !k.startsWith('mutation-miss-'));
const rows = [...findings].map(([k, f]) => { const [section, tpl, pattern] = k.split('|'); return `| ${section} | ${tpl} | ${pattern.replace(/\|/g, '\\|').slice(0, 120)} | ${f.n} | ${f.example.replace(/\|/g, '\\|').slice(0, 200)} |`; });
const doc = `# PBQ deep audit

Generated by \`npm run audit:pbq:deep\` (${SEEDS} seeds × 3 levels × ${templates.length} templates = ${pbqs} PBQs; ${chains.length} Mixed chains × 3 levels × ${MIX_SEEDS} seeds = ${mixed} PBQs; mutation testing on ${MUT_SEEDS} seeds × 3 levels per template). Same validators as the runtime guard and the default test suite (\`tests/pbq-debrief.test.ts\`, \`tests/pbq-mutation.test.ts\`, \`tests/pbq-audit.test.ts\`), on more seeds.

**Result: ${failing.length ? `${failing.length} finding patterns` : 'no findings'}.**

## Findings

${rows.length ? ['| Section | Template | Pattern | Count | Example |', '|---|---|---|---|---|', ...rows].join('\n') : 'None.'}

## Mutation catch rates (raw, load-bearing)

| Kind | Raw caught | Load-bearing caught |
|---|---|---|
${mutRows.join('\n')}

Load-bearing is defined in \`tests/pbq-mutants.ts\` and the mutation section below.

## Answer-leak statistics (single-select tasks with 4+ options, 100+ samples)

| Task | Samples | Key in its most common position | Key is the unique longest option | Limit (1/n + 15 points) |
|---|---|---|---|---|
${leakRows.join('\n')}
`;
if (write) writeReportSection('audit-deep', doc);
for (const [k, f] of failing) console.log(`${k.split('|').slice(0, 2).join(' ')} ×${f.n}: ${f.example.slice(0, 220)}`);
log(`audit:pbq:deep: ${pbqs + mixed} PBQs, ${failing.length} finding patterns${write ? ' (docs/pbq-reports.md written)' : ''}`);
process.exitCode = failing.length ? 1 : 0;
