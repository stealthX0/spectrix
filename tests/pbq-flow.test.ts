/** Selection (retry weak, mock topics, mixed chains) and debrief/flag export text. */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { answerText, debriefMarkdown, flagsMarkdown } from '../shared/pbq/debriefText';
import { MANIFEST } from '../shared/pbq/manifest';
import { availableTopics } from '../shared/pbq/registry';
import { createRng } from '../shared/pbq/rng';
import { SAMPLE_PBQ } from '../shared/pbq/sample';
import { scorePbq } from '../shared/pbq/scoring';
import { pickChain, pickMockTopics, pickTemplate, retryWeakTemplate } from '../shared/pbq/select';

describe('selection', () => {
  it('retry weak targets the highest-weight concept and prefers another template', () => {
    const m = [
      { id: 'a1', version: 1, topic: 'siem' as const, name: 'a', concepts: ['beaconing'], provides: [], accepts: [], mixable: false },
      { id: 'a2', version: 1, topic: 'siem' as const, name: 'b', concepts: ['beaconing', 'password-spray'], provides: [], accepts: [], mixable: false },
    ];
    for (let s = 0; s < 20; s++) {
      const r = retryWeakTemplate({ beaconing: 3, 'password-spray': 1 }, createRng(s), 'a1', m);
      assert.equal(r?.concept, 'beaconing'); assert.equal(r?.entry.id, 'a2');
    }
    assert.equal(retryWeakTemplate({ 'password-spray': 2 }, createRng(1), 'a2', m)?.entry.id, 'a2', 'only template covering it');
    assert.equal(retryWeakTemplate({}, createRng(1), undefined, m), null);
  });
  it('mock picks 3-5 distinct topics, uncovered first', () => {
    const avail = availableTopics();
    for (let s = 0; s < 30; s++) {
      const t = pickMockTopics(createRng(s), avail, ['siem', 'vuln']);
      assert.ok(t.length >= 3 && t.length <= 5 && new Set(t).size === t.length);
      assert.ok(!t.includes('siem') && !t.includes('vuln'));
    }
    assert.deepEqual(pickMockTopics(createRng(1), ['siem', 'vuln']), []);
  });
  it('mixed avoids covered topics when possible; template pick avoids the last one', () => {
    for (let s = 0; s < 20; s++) {
      const c = pickChain(createRng(s), ['phishing']);
      assert.ok(c && c.every((e) => e.topic !== 'phishing'));
    }
    assert.equal(pickTemplate('siem', createRng(1))?.topic, 'siem');
    assert.ok(MANIFEST.every((m) => m.version >= 1));
  });
});

describe('debrief text', () => {
  it('names answers, keys and the code, and stays plain', () => {
    const answers = { t1: { ids: ['ip-ext'] }, t2: { ids: ['u-root'] } };
    const score = scorePbq(SAMPLE_PBQ.tasks, answers, {}, 'practice');
    const md = debriefMarkdown([SAMPLE_PBQ], [score], [answers]);
    assert.match(md, /# PBQ debrief: 33%/); assert.match(md, /Code: sample@1\/0\/1/); assert.match(md, /Your answer: root/); assert.match(md, /Correct: ops/);
    assert.match(md, /does not predict|do not predict/);
    const plain = debriefMarkdown([SAMPLE_PBQ], [score], [answers], false);
    assert.ok(!plain.includes('# '));
    assert.equal(answerText(SAMPLE_PBQ.tasks[2], undefined), '(not answered)');
    assert.match(flagsMarkdown([{ id: 'f', at: 1, code: 'x@1/1/1', taskId: 't1', taskText: 'q', answer: 'a', key: 'k', note: '', category: 'bad-question', content: 'x v1' }]), /x@1\/1\/1 \/ t1/);
    const inacc = flagsMarkdown([{ id: 'g', at: 1, code: 'x@1/1/1', taskId: 't1', taskText: 'q', answer: 'a', key: 'k', note: '', category: 'inaccuracy', content: 'x v1' }]);
    assert.match(inacc, /- Category: Inaccuracy/);
    assert.match(inacc, /- Content version: x v1/);
    const quoted = flagsMarkdown([{ id: 'f', at: 1, code: 'x@1/1/1', taskId: 't1', taskText: 'q', answer: 'a', key: 'k', note: 'line one\n# not a heading', category: 'bad-question', content: '' }]);
    assert.match(quoted, /^> # not a heading$/m);
    assert.doesNotMatch(quoted, /^# not a heading$/m);
  });
});

describe('How to use this lab (honest limits)', async () => {
  const { HOW_TO } = await import('../shared/pbq/howTo');
  const text = HOW_TO.flatMap((s) => [s.heading, ...s.items]).join(' ');
  it('states the limits: unofficial, PBQ-style only, no Reporting and Communication, scores do not predict, verify content', () => {
    assert.match(text, /unofficial/i);
    assert.match(text, /not affiliated with or endorsed by CompTIA/);
    assert.match(text, /performance-based style tasks only/);
    assert.match(text, /multiple-choice/);
    assert.match(text, /Reporting and Communication domain is not covered/);
    assert.match(text, /does not predict a real exam result/);
    assert.match(text, /official CompTIA exam objectives/);
  });
  it('makes no marketing claims about passing', () => {
    assert.doesNotMatch(text, /\b(guarantee|pass the exam|pass your exam|ace|certified in|100%)\b/i);
  });
});

describe('How to use this lab: exam facts match official CompTIA material (second audit, D2)', async () => {
  const { HOW_TO } = await import('../shared/pbq/howTo');
  const text = HOW_TO.flatMap((s) => [s.heading, ...s.items]).join(' ');
  it('names the three in-scope domains exactly as the CS0-003 objectives do', () => {
    assert.match(text, /Security Operations, Vulnerability Management, and Incident Response and Management/);
  });
  it('does not claim scaled scoring (not confirmed on a page reachable by the audit); describes the cut score CompTIA states', () => {
    assert.doesNotMatch(text, /\bscaled\b/);
    assert.match(text, /cut score/);
  });
});
