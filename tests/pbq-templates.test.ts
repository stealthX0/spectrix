/**
 * Property suite for every registered template, at every level, across PBQ_SEEDS seeds (default 300; PBQ_SEEDS=50 is
 * the quick mode): schema, solver agreement, safety, determinism, speed, diversity, stream split and answer leaks.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { DIFFICULTY, LEVELS } from '../shared/pbq/difficulty';
import { generate } from '../shared/pbq/generate';
import { selfCheck } from '../shared/pbq/guard';
import { MANIFEST } from '../shared/pbq/manifest';
import { createRng, splitStreams } from '../shared/pbq/rng';
import { allTemplates, SEEDS, timeOrderProblems } from './pbq-support';

const templates = await allTemplates();

describe('PBQ template registry', () => {
  it('has at least one template and unique ids', () => {
    assert.ok(templates.length >= 1);
    assert.equal(new Set(templates.map((t) => t.id)).size, templates.length);
  });
  it('manifest matches the loaded templates exactly', () => {
    const fromCode = templates.map((t) => ({ id: t.id, version: t.version, topic: t.topic, provides: t.provides, accepts: t.accepts, concepts: t.concepts })).sort((a, b) => (a.id < b.id ? -1 : 1));
    const fromManifest = MANIFEST.map((m) => ({ id: m.id, version: m.version, topic: m.topic, provides: m.provides, accepts: m.accepts, concepts: m.concepts })).sort((a, b) => (a.id < b.id ? -1 : 1));
    assert.deepEqual(fromManifest, fromCode);
  });
});

for (const tpl of templates) {
  describe(`template ${tpl.id}`, () => {
    for (const level of LEVELS) {
      it(`L${level}: every seed passes validation, solver, safety and time-order checks`, () => {
        const failures: string[] = [];
        let slowest = 0;
        for (let seed = 1; seed <= SEEDS; seed++) {
          const t0 = performance.now();
          const { pbq, problems } = selfCheck([tpl], seed, level);
          slowest = Math.max(slowest, performance.now() - t0);
          const all = [...problems, ...(pbq ? pbq.artifacts.flatMap(timeOrderProblems) : [])];
          if (pbq) {
            const total = pbq.tasks.reduce((s, t) => s + t.points, 0);
            if (!(total > 0)) all.push('points do not add up');
            for (const t of pbq.tasks) if (t.exhibitRefs.length === 0) all.push(`${t.id} names no exhibit`);
          }
          if (all.length) failures.push(`seed ${seed}: ${all.slice(0, 3).join(' | ')}`);
          if (failures.length > 5) break;
        }
        assert.deepEqual(failures, []);
        assert.ok(slowest < 500, `slowest generation ${slowest.toFixed(1)} ms`);
      });
    }

    it('is deterministic (same seed, same output)', () => {
      for (const level of LEVELS) for (const seed of [3, 99, 4242]) {
        assert.deepEqual(generate([tpl], seed, level), generate([tpl], seed, level));
      }
    });

    it('changing the noise stream alone does not change the facts', () => {
      for (const level of LEVELS) for (const seed of [1, 2, 3, 77]) {
        const a = splitStreams(seed);
        const b = { ...splitStreams(seed), noise: createRng(seed ^ 0xdeadbeef) };
        assert.deepEqual(tpl.drawFacts(a, level), tpl.drawFacts(b, level));
      }
    });

    it('diversity: 2+ variants, near-unique outputs, several phrasings and contexts', () => {
      const variants = new Set<string>(); const intros = new Set<string>(); const contexts = new Set<string>(); const seen = new Set<string>();
      let dup = 0;
      const n = Math.min(SEEDS, 200);
      for (let seed = 1; seed <= n; seed++) {
        const p = generate([tpl], seed, 2);
        variants.add(p.variant); intros.add(p.intro.replace(/[A-Z]{2,}-[\w-]+|[\w-]+-\d+/g, 'X')); contexts.add(p.context.replace(/^[^.]*?(hosts|recently|has|runs|is|uses|keeps|must|relies|stores|processes)/, '$1'));
        const key = JSON.stringify([p.artifacts, p.tasks.map((t) => [t.options, t.key])]);
        if (seen.has(key)) dup++; seen.add(key);
      }
      assert.ok(variants.size >= 2, `variants ${[...variants]}`);
      assert.ok(dup / n < 0.01, `duplicate rate ${dup}/${n}`);
      assert.ok(intros.size >= 3, `intros ${intros.size}`);
      assert.ok(contexts.size >= 3, `contexts ${contexts.size}`);
    });

    it('answer leaks: correct option position and length are not predictable', () => {
      const pos = new Map<string, number[]>(); const longest = new Map<string, number>(); const count = new Map<string, number>(); const nOpts = new Map<string, number>();
      // Independent seeds per level (seed + level offset) so every sample counts; the threshold is unchanged.
      for (let seed = 1; seed <= SEEDS; seed++) for (const level of LEVELS) {
        for (const t of generate([tpl], seed + level * 1_000_003, level).tasks) {
          if (t.type !== 'single' || t.options.length < 4) continue;
          const n = t.options.length;
          // Grouped by task id and option count: a task may show more options at higher levels, and each count has
          // its own fair share 1/n.
          const key = `${t.id} (${n} options)`;
          const idx = t.options.findIndex((o) => o.id === t.key.ids![0]);
          const arr = pos.get(key) ?? Array(n).fill(0); arr[idx]++; pos.set(key, arr);
          const lens = t.options.map((o) => o.text.length);
          const max = Math.max(...lens);
          if (lens[idx] === max && lens.filter((l) => l === max).length === 1) longest.set(key, (longest.get(key) ?? 0) + 1);
          count.set(key, (count.get(key) ?? 0) + 1); nOpts.set(key, n);
        }
      }
      for (const [id, c] of count) {
        if (c < 30) continue;
        // 1/n plus a 10-point margin plus three standard deviations of a fair shuffle at this sample size: strict on
        // large samples, and not flaky for tasks that appear in only some PBQs (small c at low PBQ_SEEDS).
        const p0 = 1 / nOpts.get(id)!;
        const limit = p0 + 0.1 + 3 * Math.sqrt((p0 * (1 - p0)) / c);
        const maxPos = Math.max(...pos.get(id)!) / c;
        assert.ok(maxPos <= limit, `${tpl.id}/${id}: correct in one position ${(maxPos * 100).toFixed(0)}%`);
        const l = (longest.get(id) ?? 0) / c;
        assert.ok(l <= limit, `${tpl.id}/${id}: correct is the longest option ${(l * 100).toFixed(0)}%`);
      }
    });

    it('answer leaks: timestamps do not share one seconds value (whole minutes, :00, are allowed)', () => {
      // When events are placed at whole-minute offsets from one base time they all share its seconds, and the few rows
      // built differently (often the attacker's) stand out. Average, per exhibit title, the share of the most common
      // seconds value over seeds; a 6-line exhibit sharing two values by chance stays well under the limit.
      const shares = new Map<string, number[]>();
      for (let seed = 1; seed <= Math.min(SEEDS, 60); seed++) for (const level of LEVELS) {
        for (const a of generate([tpl], seed + level * 7919, level).artifacts) {
          // Sub-second stamps (packet captures, 12:00:01.000123) are skipped: a TCP handshake really fits in one second.
          const secs = a.lines.map((l) => /(?<!\d)\d{2}:\d{2}:(\d{2})(?![\d.])/.exec(l)?.[1]).filter((x): x is string => !!x);
          if (secs.length < 5 || secs.every((x) => x === '00')) continue;
          const c = new Map<string, number>();
          for (const x of secs) c.set(x, (c.get(x) ?? 0) + 1);
          const key = a.title.replace(/[\d.:-]+/g, '#').replace(/ for \S+/, '');
          (shares.get(key) ?? shares.set(key, []).get(key)!).push(Math.max(...c.values()) / secs.length);
        }
      }
      for (const [title, v] of shares) {
        const mean = v.reduce((x, y) => x + y, 0) / v.length;
        assert.ok(mean <= 0.3, `${tpl.id} "${title}": ${(mean * 100).toFixed(0)}% of timestamps share one seconds value on average`);
      }
    });
    it('supports every level with the task counts of the difficulty knobs', () => {
      for (const level of LEVELS) {
        const p = generate([tpl], 5, level);
        const [min, max] = DIFFICULTY[level].tasks;
        assert.ok(p.tasks.length >= min && p.tasks.length <= max);
      }
    });
  });
}
