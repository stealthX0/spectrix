/** Mixed chains (shared CoreFacts, solver agreement, only valid chains offered) and the runtime self-check guard. */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { drawCoreFacts } from '../shared/pbq/core';
import { buildSegments } from '../shared/pbq/generate';
import { generateChecked, selfCheck } from '../shared/pbq/guard';
import { MANIFEST } from '../shared/pbq/manifest';
import { chainValid, validChains } from '../shared/pbq/registry';
import { createRng, deriveSeed } from '../shared/pbq/rng';
import type { PbqTemplate } from '../shared/pbq/types';
import { allTemplates, SEEDS } from './pbq-support';

const templates = await allTemplates();
const byId = (id: string) => templates.find((t) => t.id === id)!;
const chains = validChains();
const N = Math.max(5, Math.floor(SEEDS / 15));

describe('mixed chains', () => {
  it('there are valid chains and every chain is valid by provides/accepts', () => {
    assert.ok(chains.length > 0);
    for (const c of chains) assert.ok(chainValid(c));
  });
  it('invalid chains are rejected', () => {
    const m = (id: string) => MANIFEST.find((x) => x.id === id)!;
    assert.equal(chainValid([m('siem-auth')]), false, 'single segment');
    assert.equal(chainValid([m('phish-headers'), m('phish-headers')]), false, 'same topic');
    assert.equal(chainValid([m('ir-p0'), m('phish-headers')]), false, 'nothing provided for phishing');
    assert.equal(chainValid([m('vuln-triage'), m('fw-rules')]), false, 'not mixable');
    for (const c of chains) assert.ok(c.every((e) => e.mixable));
  });
  for (const chain of chains) {
    const ids = chain.map((c) => c.id);
    it(`${ids.join(' + ')}: valid, solvers agree, shared story`, () => {
      const tpls = ids.map(byId);
      for (const level of [1, 2, 3] as const) for (let seed = 1; seed <= N; seed++) {
        const { pbq, problems } = selfCheck(tpls, seed, level);
        assert.deepEqual(problems, [], `${ids.join('+')} seed ${seed} L${level}`);
        assert.ok(pbq!.tasks.every((t) => t.topic === byId(ids[Number(/^s(\d)-/.exec(t.id)![1]) - 1]).topic), 'task keeps its own topic tag');
        // Story coherence: some CoreFacts identifier appears in exhibits of at least two segments.
        const core = drawCoreFacts(createRng(deriveSeed(seed, 'core')));
        const segs = buildSegments(tpls, seed, level).map((b) => b.segment.artifacts.flatMap((a) => a.lines).join('\n'));
        const idsCore = [core.actorIp, core.c2Domain, core.users[0].name, core.users[0].host, core.users[0].ip, core.domain, core.dc.host];
        assert.ok(idsCore.some((v) => segs.filter((s) => s.includes(v)).length >= 2), `${ids.join('+')} seed ${seed}: no shared identifiers`);
      }
    });
  }
});

describe('runtime guard', () => {
  const good = byId('siem-auth');
  const broken: PbqTemplate = { ...good, id: 'broken-tpl', solve: (seg, level) => { const r = good.solve(seg, level); return { ...r, keys: { ...r.keys, src: { ids: ['nope'] } } }; } };
  let flaky = 0;
  const sometimes: PbqTemplate = { ...good, id: 'flaky-tpl', build: (f, r, l) => { if (flaky++ < 2) throw new Error('boom'); return good.build(f, r, l); } };

  it('rejects a broken template and records each failure', () => {
    const fails: string[] = [];
    const r = generateChecked([broken], 7, 2, { reroll: true, onFailure: (code, reason) => fails.push(`${code}: ${reason}`) });
    assert.equal(r.ok, false);
    assert.equal(fails.length, 20);
    assert.match(fails[0], /solver disagrees on src/);
  });
  it('re-rolls a generated seed after a failure', () => {
    flaky = 0;
    const r = generateChecked([sometimes], 7, 2, { reroll: true });
    assert.ok(r.ok && r.tries === 3 && r.pbq.seed !== 7);
  });
  it('never re-rolls an entered code', () => {
    flaky = 0;
    const fails: string[] = [];
    const r = generateChecked([sometimes], 7, 2, { reroll: false, onFailure: (c) => fails.push(c) });
    assert.ok(!r.ok && /did not pass the self-check/.test(r.error));
    assert.equal(fails.length, 1);
  });
  it('re-rolls to avoid recent-history collisions only for generated seeds', () => {
    const first = generateChecked([good], 11, 2, { reroll: true });
    assert.ok(first.ok);
    const fp = first.ok ? first.pbq.fingerprint : [];
    const again = generateChecked([good], 11, 2, { reroll: true, collides: (f) => f.join() === fp.join() });
    assert.ok(again.ok && again.pbq.seed !== 11);
    const entered = generateChecked([good], 11, 2, { reroll: false, collides: () => true });
    assert.ok(entered.ok && entered.pbq.seed === 11);
  });
});
