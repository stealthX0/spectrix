/**
 * Audit gates (audit E1/B2-B5): the shared audit checks over every template, 1,000-seed data-realism property tests,
 * the solver's redacted view, the IR/VM wording classifiers, and parity between the runtime guard and the tests.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { auditProblems, realismProblems } from '../shared/pbq/audit';
import { consistencyProblems } from '../shared/pbq/audit/consistency';
import { generate } from '../shared/pbq/generate';
import { generateChecked, selfCheck } from '../shared/pbq/guard';
import { IR_ACTIONS, classifyAction, type ActionId } from '../shared/pbq/rules/ir';
import { classifyInterim, type InterimAction } from '../shared/pbq/rules/vuln';
import { safetyProblems } from '../shared/pbq/safety';
import { solverView } from '../shared/pbq/solverView';
import type { Level, PbqTemplate } from '../shared/pbq/types';
import { buildSegments } from '../shared/pbq/generate';
import { allTemplates, SEEDS } from './pbq-support';

const templates = await allTemplates();
const REALISM_SEEDS = Math.max(30, Number(process.env.PBQ_REALISM_SEEDS ?? (SEEDS >= 300 ? 1000 : SEEDS)) || 1000);

describe('PBQ audit: data realism property tests', () => {
  for (const tpl of templates) {
    it(`${tpl.id}: ${REALISM_SEEDS} seeds have valid IPs, ports, timestamps, sizes, CVSS, headers and time order`, () => {
      const failures: string[] = [];
      for (let seed = 1; seed <= REALISM_SEEDS; seed++) {
        const level = ((seed % 3) + 1) as Level;
        const p = generate([tpl], seed + 50_000, level);
        const text = p.artifacts.flatMap((a) => a.lines).join('\n');
        const probs = [...realismProblems(p), ...safetyProblems(text), ...auditProblems(p).filter((x) => /time order/.test(x))];
        if (probs.length) failures.push(`${p.code}: ${probs.slice(0, 2).join(' | ')}`);
        if (failures.length > 4) break;
      }
      assert.deepEqual(failures, []);
    });
  }
});

describe('PBQ audit: cross-exhibit consistency', () => {
  for (const tpl of templates) {
    it(`${tpl.id}: facts quoted in tasks and walkthroughs appear in the exhibits`, () => {
      const failures: string[] = [];
      for (let seed = 1; seed <= Math.min(SEEDS, 200); seed++) for (const level of [1, 2, 3] as Level[]) {
        const p = generate([tpl], seed + 9_000, level);
        const probs = auditProblems(p);
        if (probs.length) failures.push(`${p.code}: ${probs.slice(0, 2).join(' | ')}`);
        if (failures.length > 4) break;
      }
      assert.deepEqual(failures, []);
    });
  }
  it('the checker flags a walkthrough step that names an IP missing from every exhibit', () => {
    const p = generate([templates[0]], 1, 2);
    p.walkthrough.push({ text: 'Then check 203.0.113.250 in Exhibit A.' });
    assert.ok(consistencyProblems(p).some((x) => x.includes('203.0.113.250')));
  });
  it('the realism checker flags a CVSS score that does not match its vector and a 304 with a body', () => {
    const p = generate([templates[0]], 1, 2);
    p.artifacts[0].lines.push('F-99  CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H  7.5', '10.0.0.5 - - [01/Jan/2025:00:00:01 +0000] "GET / HTTP/1.1" 304 5120 "-" "x"');
    const probs = realismProblems(p);
    assert.ok(probs.some((x) => /computes to 9.8/.test(x)));
    assert.ok(probs.some((x) => /HTTP 304/.test(x)));
  });
});

describe('PBQ audit: the solver view is redacted', () => {
  for (const tpl of templates) {
    it(`${tpl.id}: no keys, explanations, hints, evidence, walkthrough, variant or meaningful ids reach the solver`, () => {
      for (const level of [1, 2, 3] as Level[]) {
        const [b] = buildSegments([tpl], 11, level);
        const { view } = solverView(b.segment);
        const json = JSON.stringify(view);
        for (const banned of ['"key"', '"explanations"', '"hints"', '"evidenceRefs"', '"walkthrough"', '"reason"', '"takeaway"', '"plausible"', '"rules"', '"variant"', '"meta"']) assert.ok(!json.includes(banned), `${banned} in view`);
        for (const t of view.tasks) {
          for (const o of t.options) assert.match(o.id, /^o\d+$/);
          for (const r of t.rows ?? []) assert.match(r.id, /^r\d+$/);
        }
        // No real (meaningful) option id survives anywhere in the view.
        const realIds = b.segment.tasks.flatMap((t) => [...t.options.map((o) => o.id), ...(t.rows ?? []).map((r) => r.id)]).filter((id) => id.length > 4 && /[-_]/.test(id));
        const viewIds = JSON.stringify(view.tasks.map((t) => [t.options.map((o) => o.id), t.rows?.map((r) => r.id), t.diagram?.nodes.map((n) => n.id)]));
        for (const id of realIds) assert.ok(!viewIds.includes(`"${id}"`), `${id} leaked into the view`);
      }
    });
  }
});

describe('PBQ audit: rule-table wording classifiers read every judgment option as intended', () => {
  it('classifyAction / classifyInterim agree with the generator on every IR and VM judgment option', () => {
    const bad: string[] = [];
    for (const tpl of templates) for (let seed = 1; seed <= 40; seed++) for (const level of [1, 2, 3] as Level[]) {
      for (const t of buildSegments([tpl], seed, level)[0].segment.tasks) {
        const ruleTask = t.rules?.some((r) => r.startsWith('IR-') || r.startsWith('VM-6'));
        if (!ruleTask) continue;
        for (const o of t.options) {
          const suffix = o.id.replace(/^[a-z]+-/, '');
          if (suffix in IR_ACTIONS) {
            const got = classifyAction(o.text);
            if (got !== (suffix as ActionId)) bad.push(`${tpl.id}/${t.id}: "${o.text}" reads as ${got}, generator meant ${suffix}`);
          } else if (['compensate', 'rescore', 'wait', 'accept-silent'].includes(suffix)) {
            const got = classifyInterim(o.text);
            if (got !== (suffix as InterimAction)) bad.push(`${tpl.id}/${t.id}: "${o.text}" reads as ${got}, generator meant ${suffix}`);
          }
        }
      }
    }
    assert.deepEqual([...new Set(bad)].slice(0, 10), []);
  });
});

describe('PBQ audit: the runtime guard runs the same checks as the tests', () => {
  const good = templates.find((t) => t.id === 'siem-auth')!;
  it('rejects a PBQ whose walkthrough quotes a fact that is in no exhibit (entered code: not re-rolled)', () => {
    const bad: PbqTemplate = { ...good, id: 'bad-consistency', build: (f, r, l) => { const s = good.build(f, r, l); return { ...s, walkthrough: [...s.walkthrough, { text: 'Also pivot on 203.0.113.250.' }] }; } };
    const r = generateChecked([bad], 5, 2, { reroll: false });
    assert.equal(r.ok, false);
    if (!r.ok) assert.ok(r.problems.some((p) => p.includes('203.0.113.250')));
  });
  it('rejects a PBQ whose log exhibit is out of time order', () => {
    const bad: PbqTemplate = { ...good, id: 'bad-order', build: (f, r, l) => { const s = good.build(f, r, l); const a = s.artifacts[0]; return { ...s, artifacts: [{ ...a, lines: [...a.lines].reverse() }, ...s.artifacts.slice(1)] }; } };
    const { problems } = selfCheck([bad], 5, 2);
    assert.ok(problems.some((p) => /time order|solver/.test(p)));
  });
  it('checks solver agreement on every built task, including tasks this PBQ does not show', () => {
    const [b] = buildSegments([good], 5, 1);
    const shown = new Set(generate([good], 5, 1).tasks.map((t) => t.id));
    const hidden = b.segment.tasks.find((t) => !shown.has(t.id));
    assert.ok(hidden, 'L1 shows fewer tasks than the template builds');
    const bad: PbqTemplate = { ...good, id: 'bad-hidden', solve: (v, l) => { const r = good.solve(v, l); return { ...r, keys: { ...r.keys, [hidden!.id]: { ids: ['o99'] } } }; } };
    assert.ok(selfCheck([bad], 5, 1).problems.some((p) => p.includes(`disagrees on ${hidden!.id}`)));
  });
});
