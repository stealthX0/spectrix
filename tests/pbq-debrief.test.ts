/**
 * Independent audit, Part 1 (bounded seeds; `npm run audit:pbq:deep` runs 1,000 per template and level): debrief
 * integrity, prose checks (a/an, plurals, doubled words, duplicated sentences) and evidence-line signal, each with a
 * negative test showing it catches an injected defect.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { auditProblems } from '../shared/pbq/audit';
import { CONTEXT_EVIDENCE, evidenceSignalProblems } from '../shared/pbq/audit/evidence';
import { grammarProblems, proseProblems } from '../shared/pbq/audit/prose';
import { generate } from '../shared/pbq/generate';
import type { Level } from '../shared/pbq/types';
import { debriefCheck, debriefProblems } from './pbq-integrity';
import { allTemplates, SEEDS } from './pbq-support';

const templates = await allTemplates();
const N = Math.max(3, Math.min(8, Math.round(SEEDS / 40)));

describe('PBQ debrief integrity', () => {
  for (const tpl of templates) {
    it(`${tpl.id}: correct, all-wrong and partial answers score as the formulas say; the debrief shows the key; submit is idempotent`, () => {
      const bad: string[] = [];
      for (let seed = 1; seed <= N; seed++) for (const level of [1, 2, 3] as Level[]) bad.push(...debriefCheck(tpl, 7000 + seed, level));
      assert.deepEqual(bad.slice(0, 5), []);
    });
  }
  it('flags a key that names an option that does not exist', () => {
    const p = generate([templates[0]], 3, 2);
    const t = p.tasks.find((x) => x.type === 'single')!;
    t.key = { ids: ['nope'] };
    assert.ok(debriefProblems(p).some((x) => /does not score 100%|missing option/.test(x)));
  });
});

describe('PBQ prose checks', () => {
  it('flags a/an, singular/plural and doubled-word mistakes, and accepts correct prose', () => {
    assert.ok(grammarProblems('This is a error on an host.').length === 2);
    assert.ok(grammarProblems('Only 1 hosts and 3 user answered.').length === 2);
    assert.ok(grammarProblems('Check the the log.').length === 1);
    assert.deepEqual(grammarProblems('An hour later an SMB share, a user, an sshd log, 3 hosts, 1 host, a type 3 logon and 4625 events.'), []);
  });
  it('flags a duplicated sentence and identical hints in a generated PBQ', () => {
    const p = generate([templates[0]], 4, 2);
    p.tasks[0].reason = `${p.tasks[0].reason} ${p.tasks[0].reason}`;
    p.tasks[1].hints = [p.tasks[1].hints[0], p.tasks[1].hints[0]];
    const probs = proseProblems(p);
    assert.ok(probs.some((x) => /duplicated sentence/.test(x)));
    assert.ok(probs.some((x) => /both hints are the same/.test(x)));
  });
  it('runs inside the shared audit checks, so the runtime guard runs it too', () => {
    const p = generate([templates[0]], 4, 2);
    p.walkthrough[0] = { ...p.walkthrough[0], text: `${p.walkthrough[0].text} Then open a exhibit.` };
    assert.ok(auditProblems(p).some((x) => /should be "an exhibit"/.test(x)));
  });
});

describe('PBQ evidence-line signal', () => {
  it('flags evidence that points at a blank line or a line unrelated to the task', () => {
    const tpl = templates.find((t) => t.id === 'web-attacks')!;
    const p = generate([tpl], 5, 2);
    const t = p.tasks.find((x) => x.evidenceRefs.length && !(CONTEXT_EVIDENCE['web-attacks'] ?? []).includes(x.id))!;
    const a = p.artifacts.find((x) => x.id === t.evidenceRefs[0].artifactId)!;
    a.lines[t.evidenceRefs[0].lines[0] - 1] = 'zz-unrelated filler qq';
    assert.ok(evidenceSignalProblems(p).some((x) => x.includes(`task ${t.id}`)));
  });
  it('flags evidence that cites a table header row', () => {
    const tpl = templates.find((t) => t.id === 'vuln-cred')!;
    const p = generate([tpl], 5, 2);
    const t = p.tasks.find((x) => x.evidenceRefs.some((e) => p.artifacts.find((a) => a.id === e.artifactId)?.lines[1]?.startsWith('--')))!;
    const e = t.evidenceRefs.find((x) => p.artifacts.find((a) => a.id === x.artifactId)?.lines[1]?.startsWith('--'))!;
    e.lines = [1];
    assert.ok(evidenceSignalProblems(p).some((x) => x.includes(`task ${t.id}: evidence ${e.artifactId}:1 is a table header row`)));
  });
  it('the context-evidence allowlist names only real templates and tasks', () => {
    for (const [id, tasks] of Object.entries(CONTEXT_EVIDENCE)) {
      const tpl = templates.find((t) => t.id === id);
      assert.ok(tpl, id);
      const built = new Set<string>();
      for (let seed = 1; seed <= 30; seed++) for (const level of [1, 2, 3] as Level[]) for (const t of generate([tpl!], seed, level).tasks) built.add(t.id);
      for (const t of tasks) assert.ok(built.has(t), `${id}/${t}`);
    }
  });
});
