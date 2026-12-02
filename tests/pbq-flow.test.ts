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
    assert.match(flagsMarkdown([{ id: 'f', at: 1, code: 'x@1/1/1', taskId: 't1', taskText: 'q', answer: 'a', key: 'k', note: '' }]), /x@1\/1\/1 \/ t1/);
    const quoted = flagsMarkdown([{ id: 'f', at: 1, code: 'x@1/1/1', taskId: 't1', taskText: 'q', answer: 'a', key: 'k', note: 'line one\n# not a heading' }]);
    assert.match(quoted, /^> # not a heading$/m);
    assert.doesNotMatch(quoted, /^# not a heading$/m);
  });
});
