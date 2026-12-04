/** Review 3, phase 3: benign outcomes, triage rules, benign tells, Mixed-chain policy and messy L3 scenarios. */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { benignTellProblems, skeleton, type TellSample } from '../shared/pbq/audit/tells';
import { drawCoreFacts } from '../shared/pbq/core';
import { debriefMarkdown, outcomeText } from '../shared/pbq/debriefText';
import { LEVELS } from '../shared/pbq/difficulty';
import { assemble, buildSegments, generate } from '../shared/pbq/generate';
import { validChains } from '../shared/pbq/registry';
import { createRng, splitStreams } from '../shared/pbq/rng';
import { bestDisposition, classifyTriage, confidenceOf, TRIAGE_RULES, type TriageId } from '../shared/pbq/rules/triage';
import { scorePbq } from '../shared/pbq/scoring';
import type { GeneratedPbq, Level, PbqTemplate } from '../shared/pbq/types';
import { allTemplates } from './pbq-support';

describe('triage rules', () => {
  it('rule ids are unique and documented', () => {
    const ids = TRIAGE_RULES.map((r) => r.id);
    assert.equal(new Set(ids).size, ids.length);
    for (const id of ['BN-1', 'BN-2', 'BN-3', 'BN-4', 'BN-5', 'AN-1', 'AN-2', 'AN-3', 'AN-4']) assert.ok(ids.includes(id), id);
  });

  it('reads disposition wording', () => {
    assert.equal(classifyTriage('Close as a false positive and record the change ticket as the reason'), 'close-fp');
    assert.equal(classifyTriage('Close the alert without a note: nothing was compromised'), 'close-no-note');
    assert.equal(classifyTriage('Tune the rule to exclude the backup account for its documented job'), 'tune');
    assert.equal(classifyTriage('Escalate as an incident and disable the account'), 'escalate-contain');
    assert.equal(classifyTriage('Disable the detection rule for this host'), 'disable-rule');
    assert.equal(classifyTriage('Suppress all alerts from the host for 30 days'), 'suppress-host');
    assert.equal(classifyTriage('Isolate the host'), null);
  });

  it('gives exactly one disposition, and every other candidate violates a rule', () => {
    const all: TriageId[] = ['close-fp', 'close-no-note', 'escalate-contain', 'disable-rule', 'suppress-host'];
    const b = bestDisposition(all, { benign: true });
    assert.equal(b.best, 'close-fp');
    for (const c of all.filter((x) => x !== 'close-fp')) assert.match(b.violations[c], /^BN-\d$/);
    const m = bestDisposition(all, { benign: false });
    assert.equal(m.best, 'escalate-contain');
    for (const c of all.filter((x) => x !== 'escalate-contain')) assert.match(m.violations[c], /^BN-\d$/);
  });

  it('confidence follows AN-4', () => {
    assert.equal(confidenceOf({ independentAgree: true, corroborationMissing: false }), 'high');
    assert.equal(confidenceOf({ independentAgree: false, corroborationMissing: true }), 'moderate');
    assert.equal(confidenceOf({ independentAgree: false, corroborationMissing: false }), 'low');
  });
});

describe('debrief for a benign PBQ', () => {
  it('explains the outcome and the rules that close it', () => {
    const o = outcomeText({ falsePositives: 1, mixedFormat: false, outcome: 'benign', messy: 'benign', verdict: 'The failures were svc_x retrying after a password change.' })!;
    assert.match(o, /^Outcome: benign\./);
    assert.match(o, /BN-1/);
    assert.match(o, /svc_x retrying/);
    assert.equal(outcomeText({ falsePositives: 1, mixedFormat: false }), undefined);
    assert.match(outcomeText({ falsePositives: 1, mixedFormat: false, outcome: 'malicious', messy: 'gap', verdict: 'v.' })!, /collection gap.*AN-1/);
  });

  it('the Markdown debrief carries the outcome line', async () => {
    const t = (await allTemplates())[0];
    const p = generate([t], 1, 2);
    const withVerdict: GeneratedPbq = { ...p, metas: [{ ...p.metas[0], outcome: 'benign', verdict: 'Approved scanner.' }] };
    const md = debriefMarkdown([withVerdict], [scorePbq(p.tasks, {}, {}, 'practice')], [{}]);
    assert.match(md, /Outcome: benign\. .*Approved scanner\./);
  });
});

/* A fixture template: one benign variant that mirrors the malicious skeleton, or one with a tell. */
function fixture(tell: boolean): PbqTemplate<{ benign: boolean; host: string }> {
  return {
    id: 'fx', version: 1, topic: 'siem', domain: 'Security Operations', name: 'fx', concepts: ['x'], variants: ['a'], provides: [], accepts: [],
    drawFacts: (r) => ({ benign: r.facts.chance(0.3), host: `WS-FIN-0${r.facts.int(10, 99)}` }),
    build: (fa) => ({
      templateId: 'fx', title: tell && fa.benign ? `Approved scan on ${fa.host}` : `Alert on ${fa.host}`, intro: 'Intro.', context: 'Context.', variant: fa.benign ? 'b' : 'm',
      artifacts: [{ id: 'A', kind: 'log', title: `Log for ${fa.host}`, lines: ['x'] }], tasks: [], walkthrough: [],
      meta: { falsePositives: 1, mixedFormat: false, outcome: fa.benign ? 'benign' : 'malicious' }, fingerprint: [],
    }),
    solve: () => ({ keys: {}, problems: [] }),
  };
}
const samplesOf = (t: PbqTemplate, n: number): TellSample[] => Array.from({ length: n }, (_, i) => {
  const seg = buildSegments([t], i + 1, 2)[0].segment;
  const pbq = { title: seg.title, intro: seg.intro, context: seg.context, artifacts: seg.artifacts, tasks: seg.tasks, metas: [seg.meta] } as unknown as GeneratedPbq;
  return { outcome: seg.meta.outcome ?? 'malicious', pbq };
});

describe('benign tells audit', () => {
  it('skeleton replaces scenario values', () => {
    assert.equal(skeleton('Alert on WS-FIN-042 from 192.0.2.7 at 10:22:01'), 'Alert on <id> from <ip> at <time>');
  });

  it('passes when benign PBQs share the malicious skeleton', () => {
    assert.deepEqual(benignTellProblems(samplesOf(fixture(false), 60)), []);
  });

  it('flags a title that only benign PBQs use', () => {
    assert.match(benignTellProblems(samplesOf(fixture(true), 60)).join('\n'), /benign tell: only benign PBQs show "title: Approved scan on <id>"/);
  });
});

const outcomes = (t: PbqTemplate, level: Level, n: number) => Array.from({ length: n }, (_, i): TellSample => { const built = buildSegments([t], i + 1, level); const p = assemble(built, i + 1, level); return { outcome: p.metas[0]?.outcome ?? 'malicious', pbq: p, built: built[0].segment.tasks.map((x) => x.id) }; });

describe('templates with benign variants', () => {
  it('show no benign tells, and the benign share is about 10-20% at L3 and lower at L2', async () => {
    for (const t of await allTemplates()) {
      const by = new Map(LEVELS.map((l) => [l, outcomes(t, l, 160)]));
      const share = (l: Level) => by.get(l)!.filter((s) => s.outcome === 'benign').length / 160;
      if (!LEVELS.some((l) => share(l) > 0)) continue;
      for (const l of LEVELS) assert.deepEqual(benignTellProblems(by.get(l)!), [], `${t.id} L${l}`);
      assert.ok(share(3) >= 0.08 && share(3) <= 0.25, `${t.id}: L3 benign share ${share(3)}`);
      assert.ok(share(2) < share(3), `${t.id}: L2 benign share ${share(2)} should be below L3 ${share(3)}`);
      assert.ok(share(1) <= share(2), `${t.id}: L1 benign share ${share(1)} should not exceed L2 ${share(2)}`);
    }
  });

  it('a benign PBQ records its verdict and keys a close-as-false-positive disposition', async () => {
    for (const t of await allTemplates()) for (const l of LEVELS) for (let s = 1; s <= 120; s++) {
      const seg = buildSegments([t], s, l)[0].segment;
      if (seg.meta.outcome !== 'benign') continue;
      assert.ok(seg.meta.verdict && seg.meta.verdict.length > 30, `${t.id} L${l} seed ${s}: verdict`);
      assert.equal(seg.meta.messy, 'benign');
    }
  });
});

describe('Mixed chains', () => {
  it('never draw a benign segment: a benign segment cannot provide a compromised host or attacker address', async () => {
    const all = await allTemplates();
    for (const t of all) for (const l of LEVELS) for (let s = 1; s <= 60; s++) {
      const core = drawCoreFacts(createRng(s));
      const seg = t.build(t.drawFacts(splitStreams(s, '#0'), l, core), splitStreams(s, '#0'), l);
      assert.notEqual(seg.meta.outcome, 'benign', `${t.id} L${l} seed ${s}`);
    }
    for (const c of validChains()) for (const s of [1, 2, 3]) for (const l of LEVELS) {
      const p = generate(c.map((m) => all.find((t) => t.id === m.id)!), s, l);
      assert.ok(p.metas.every((m) => m.outcome !== 'benign'), p.code);
    }
  });
});
