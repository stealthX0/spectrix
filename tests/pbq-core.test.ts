import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createRng, splitStreams, isSeed, mulberry32 } from '../shared/pbq/rng';
import { article, joinList, plural, pluralize, sentence, sentenceCase, table, withArticle } from '../shared/pbq/text';
import { DIFFICULTY, LEVELS } from '../shared/pbq/difficulty';
import { parseCode, serialize } from '../shared/pbq/code';
import { readParams } from '../shared/pbq/params';
import { HINT_COST, isAnswered, scorePbq, scoreTask, taskFraction } from '../shared/pbq/scoring';
import { baseScore, parseVector, roundup, severity } from '../shared/pbq/engines/cvss';
import { allowed, firstMatch, inCidr, portMatches, type FwRule } from '../shared/pbq/engines/firewall';
import { EVENTS, LOGON_TYPES } from '../shared/pbq/constants/windows';
import { TACTICS, TECHNIQUES } from '../shared/pbq/constants/attack';
import { PORTS } from '../shared/pbq/constants/ports';
import { CONCEPTS } from '../shared/pbq/concepts';
import { IDLE_MS, initTime, interact, pause, setHidden, settle } from '../shared/pbq/timeTracker';
import { toPublic, toPublicTask } from '../shared/pbq/public';
import { SAMPLE_PBQ } from '../shared/pbq/sample';
import { validatePbq } from '../shared/pbq/validate';
import { ipAllowed, safetyProblems } from '../shared/pbq/safety';
import { bestContainment, lifecycleOrder } from '../shared/pbq/rules/ir';
import { priorityScore } from '../shared/pbq/rules/vuln';
import type { Task } from '../shared/pbq/types';

describe('PRNG', () => {
  it('mulberry32 and createRng are deterministic', () => {
    const a = mulberry32(42); const b = mulberry32(42);
    for (let i = 0; i < 100; i++) assert.equal(a(), b());
    const r1 = createRng(7); const r2 = createRng(7);
    assert.deepEqual(Array.from({ length: 50 }, () => r1.next()), Array.from({ length: 50 }, () => r2.next()));
  });
  it('different seeds and streams diverge; values stay in range', () => {
    assert.notEqual(createRng(1).next(), createRng(2).next());
    const s = splitStreams(9);
    assert.notEqual(s.facts.next(), s.noise.next());
    const r = createRng(3);
    for (let i = 0; i < 1000; i++) { const v = r.int(2, 5); assert.ok(v >= 2 && v <= 5 && Number.isInteger(v)); const f = r.next(); assert.ok(f >= 0 && f < 1); }
  });
  it('shuffle is a permutation and sample returns distinct items', () => {
    const r = createRng(11);
    const list = [1, 2, 3, 4, 5, 6];
    assert.deepEqual([...r.shuffle(list)].sort(), list);
    const s = r.sample(list, 4);
    assert.equal(new Set(s).size, 4);
  });
  it('validates seeds as unsigned 32-bit integers', () => {
    assert.ok(isSeed(0) && isSeed(4294967295));
    assert.ok(!isSeed(-1) && !isSeed(4294967296) && !isSeed(1.5) && !isSeed('1'));
  });
});

describe('text helpers', () => {
  it('a/an', () => {
    assert.equal(article('apple'), 'an'); assert.equal(article('host'), 'a'); assert.equal(article('hour'), 'an');
    assert.equal(article('user'), 'a'); assert.equal(article('SQL'), 'an'); assert.equal(article('URL'), 'a');
    assert.equal(article('FTP'), 'an'); assert.equal(article('TCP'), 'a'); assert.equal(article('8-character'), 'an');
    assert.equal(article('EDR'), 'an'); assert.equal(article('one-time'), 'a'); assert.equal(withArticle('alert'), 'an alert');
  });
  it('plurals and joins', () => {
    assert.equal(pluralize('host'), 'hosts'); assert.equal(pluralize('policy'), 'policies'); assert.equal(pluralize('box'), 'boxes');
    assert.equal(pluralize('entry'), 'entries'); assert.equal(plural(1, 'host'), '1 host'); assert.equal(plural(3, 'host'), '3 hosts');
    assert.equal(plural(0, 'analysis'), '0 analyses');
    assert.equal(joinList([]), ''); assert.equal(joinList(['a']), 'a'); assert.equal(joinList(['a', 'b']), 'a and b');
    assert.equal(joinList(['a', 'b', 'c'], 'or'), 'a, b or c');
    assert.equal(sentenceCase('hello'), 'Hello'); assert.equal(sentence('done'), 'Done.'); assert.equal(sentence('Why?'), 'Why?');
  });
  it('aligned tables', () => {
    const t = table(['a', 'bb'], [['xxx', 'y']]);
    assert.deepEqual(t, ['a    bb', '---  --', 'xxx  y']);
  });
});

describe('difficulty knobs', () => {
  it('match the spec', () => {
    assert.deepEqual(DIFFICULTY[1].tasks, [3, 4]); assert.ok(DIFFICULTY[1].falsePositives[1] <= 1);
    assert.deepEqual(DIFFICULTY[2].tasks, [4, 5]); assert.ok(DIFFICULTY[2].falsePositives[0] >= 1); assert.ok(DIFFICULTY[2].plausibleMin >= 1);
    assert.deepEqual(DIFFICULTY[2].targetMinutes, [8, 12]);
    assert.deepEqual(DIFFICULTY[3].tasks, [5, 6]); assert.ok(DIFFICULTY[3].falsePositives[0] >= 2); assert.ok(DIFFICULTY[3].mixedFormat);
    // Exam-sized logs: each level's range is well-formed, at most 75 lines, and starts above the level below it.
    for (const l of LEVELS) { const [lo, hi] = DIFFICULTY[l].targets.logLines; assert.ok(lo <= hi && hi <= 75); }
    for (const l of [2, 3] as const) assert.ok(DIFFICULTY[l].targets.logLines[0] > DIFFICULTY[(l - 1) as 1 | 2].targets.logLines[0]);
  });
});

describe('codes and params', () => {
  it('round-trips single and mixed codes', () => {
    for (const c of [
      { templates: [{ id: 'siem-auth', version: 1 }], seed: 0, level: 1 as const },
      { templates: [{ id: 'phish-hdr', version: 3 }, { id: 'win-ps', version: 2 }], seed: 4294967295, level: 3 as const },
    ]) {
      const s = serialize(c);
      const p = parseCode(s);
      assert.ok(p.ok); if (p.ok) assert.deepEqual(p.code, c);
    }
  });
  it('rejects malformed codes', () => {
    for (const bad of ['', 'x', 'siem-auth@1/1', 'siem-auth@1/1/4', 'siem-auth@0/1/1', 'siem-auth/1/1', 'Siem@1/1/1', 'a@1/1/1', 'siem-auth@1/-1/1', 'siem-auth@1/4294967296/1',
      'siem-auth@1/1.5/2', 'a1@1+a1@1/3/2', 'aa@1+bb@1+cc@1+dd@1/1/1', 'siem-auth@1/1/1/1', '<script>@1/1/1', 'x'.repeat(300), '__proto__@1/1/1']) {
      assert.equal(parseCode(bad).ok, false, bad);
    }
    assert.equal(parseCode(42 as unknown).ok, false);
  });
  it('validates URL params against whitelists', () => {
    const q = (o: Record<string, string>) => readParams((k) => o[k] ?? null);
    assert.deepEqual(q({ topic: 'siem', mode: 'exam', level: '3' }), { topic: 'siem', mode: 'exam', level: 3, rejected: [] });
    const bad = q({ topic: 'evil', mode: 'god', level: '9', code: '../x' });
    assert.equal(bad.topic, undefined); assert.equal(bad.mode, undefined); assert.equal(bad.level, undefined); assert.equal(bad.code, undefined);
    assert.deepEqual(bad.rejected.sort(), ['code', 'level', 'mode', 'topic']);
    assert.equal(q({ topic: 'mixed' }).topic, 'mixed');
    assert.equal(q({ code: 'siem-auth@1/12/2' }).code?.seed, 12);
  });
});

const T = (over: Partial<Task>): Task => ({
  id: 't', type: 'single', prompt: 'Which one is right in Exhibit A?', exhibitRefs: ['A'], points: 2, topic: 'siem', domain: 'Security Operations', concept: 'log-correlation',
  options: [{ id: 'a', text: 'A' }, { id: 'b', text: 'B' }, { id: 'c', text: 'C' }, { id: 'd', text: 'D' }], key: { ids: ['a'] },
  explanations: {}, reason: 'r', takeaway: 'k', hints: ['h1', 'h2'], evidenceRefs: [], ...over,
});

describe('scoring', () => {
  it('single is all-or-nothing', () => {
    const t = T({});
    assert.equal(taskFraction(t, { ids: ['a'] }), 1); assert.equal(taskFraction(t, { ids: ['b'] }), 0); assert.equal(taskFraction(t, undefined), 0);
    assert.equal(taskFraction(t, { ids: ['a', 'b'] }), 0);
  });
  it('multi: max(0, (right - wrong) / total correct)', () => {
    const t = T({ type: 'multi', key: { ids: ['a', 'b', 'c'] } });
    assert.equal(taskFraction(t, { ids: ['a', 'b', 'c'] }), 1);
    assert.equal(taskFraction(t, { ids: ['a', 'b'] }), 2 / 3);
    assert.equal(taskFraction(t, { ids: ['a', 'd'] }), 0);
    assert.equal(taskFraction(t, { ids: ['d'] }), 0);
    assert.equal(taskFraction(t, { ids: [] }), 0);
    assert.equal(taskFraction(t, { ids: ['a', 'a', 'b'] }), 2 / 3);
  });
  it('hotspot uses the same formula', () => {
    const t = T({ type: 'hotspot', key: { ids: ['a', 'b'] } });
    assert.equal(taskFraction(t, { ids: ['a', 'c'] }), 0); assert.equal(taskFraction(t, { ids: ['a'] }), 0.5);
  });
  it('dropdown/match: fraction of rows; unanswered rows are wrong', () => {
    const t = T({ type: 'dropdown', rows: [{ id: 'r1', label: '1' }, { id: 'r2', label: '2' }, { id: 'r3', label: '3' }, { id: 'r4', label: '4' }], key: { rows: { r1: 'a', r2: 'b', r3: 'a', r4: 'c' } } });
    assert.equal(taskFraction(t, { rows: { r1: 'a', r2: 'b' } }), 0.5);
    assert.equal(taskFraction(t, { rows: { r1: 'b', r2: 'a', r3: 'c', r4: 'a' } }), 0);
    assert.equal(taskFraction(t, undefined), 0);
    assert.equal(isAnswered(t, { rows: { r1: 'a' } }), false);
    assert.equal(isAnswered(t, { rows: { r1: 'a', r2: 'a', r3: 'a', r4: 'a' } }), true);
  });
  it('ordering: fraction of adjacent key pairs kept', () => {
    const t = T({ type: 'order', key: { ids: ['a', 'b', 'c', 'd'] } });
    assert.equal(taskFraction(t, { ids: ['a', 'b', 'c', 'd'] }), 1);
    assert.equal(taskFraction(t, { ids: ['d', 'c', 'b', 'a'] }), 0);
    assert.equal(taskFraction(t, { ids: ['b', 'c', 'd', 'a'] }), 2 / 3);
    assert.equal(taskFraction(t, { ids: ['c', 'd', 'a', 'b'] }), 2 / 3);
    assert.equal(taskFraction(t, undefined), 0);
  });
  it('hints cost 10% each in practice only, floored at 0', () => {
    const t = T({ points: 2 });
    assert.equal(scoreTask(t, { ids: ['a'] }, 1, 'practice').earned, 2 - 2 * HINT_COST);
    assert.equal(scoreTask(t, { ids: ['a'] }, 2, 'practice').earned, 2 * 0.8);
    assert.equal(scoreTask(t, { ids: ['a'] }, 2, 'exam').earned, 2);
    assert.equal(scoreTask(T({ type: 'multi', key: { ids: ['a', 'b', 'c', 'd'] }, points: 1 }), { ids: ['a'] }, 2, 'practice').earned, 0.25 - 0.2);
    assert.equal(scoreTask(T({ type: 'multi', key: { ids: ['a', 'b', 'c'] }, points: 1 }), { ids: ['a', 'd'] }, 2, 'practice').earned, 0);
  });
  it('totals are weighted by points', () => {
    const tasks = [T({ id: 'x', points: 1 }), T({ id: 'y', points: 3 })];
    const s = scorePbq(tasks, { x: { ids: ['a'] }, y: { ids: ['b'] } }, {}, 'exam');
    assert.equal(s.pct, 0.25);
    assert.equal(scorePbq(tasks, {}, {}, 'exam').pct, 0);
  });
});

describe('CVSS v3.1 calculator', () => {
  const cases: [string, number][] = [
    ['AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8], ['AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10.0], ['AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 7.8],
    ['AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 8.8], ['AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1], ['AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H', 9.9],
    ['AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', 8.1], ['AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', 0.0],
  ];
  for (const [v, s] of cases) it(`${v} = ${s}`, () => assert.equal(baseScore(parseVector(v)!), s));
  it('roundup and severity', () => {
    assert.equal(roundup(4.02), 4.1); assert.equal(roundup(4.0), 4.0); assert.equal(roundup(4.0001), 4.1); assert.equal(roundup(4.000001), 4.0);
    assert.equal(severity(0), 'None'); assert.equal(severity(9.8), 'Critical'); assert.equal(severity(6.1), 'Medium');
    assert.equal(parseVector('nonsense'), null);
  });
});

describe('firewall rule simulator', () => {
  const rules: FwRule[] = [
    { id: '10', action: 'DENY', src: '10.0.5.0/24', dst: 'ANY', port: 'ANY', proto: 'ANY' },
    { id: '20', action: 'ALLOW', src: 'ANY', dst: '10.0.1.10', port: '443', proto: 'TCP' },
    { id: '30', action: 'ALLOW', src: '10.0.0.0/16', dst: '10.0.2.0/24', port: '1433,3306', proto: 'TCP' },
    { id: '40', action: 'ALLOW', src: '10.0.0.0/16', dst: 'ANY', port: '1000-2000', proto: 'UDP' },
  ];
  it('first match wins and default deny applies', () => {
    assert.equal(firstMatch(rules, { src: '10.0.5.9', dst: '10.0.1.10', port: 443, proto: 'TCP' })?.id, '10');
    assert.equal(firstMatch(rules, { src: '203.0.113.5', dst: '10.0.1.10', port: 443, proto: 'TCP' })?.id, '20');
    assert.equal(firstMatch(rules, { src: '10.0.3.4', dst: '10.0.2.7', port: 3306, proto: 'TCP' })?.id, '30');
    assert.equal(firstMatch(rules, { src: '10.0.3.4', dst: '10.0.2.7', port: 22, proto: 'TCP' }), null);
    assert.equal(allowed(rules, { src: '10.0.3.4', dst: '10.9.9.9', port: 1500, proto: 'UDP' }), true);
    assert.equal(allowed(rules, { src: '10.0.3.4', dst: '10.9.9.9', port: 1500, proto: 'TCP' }), false);
  });
  it('CIDR and port helpers', () => {
    assert.ok(inCidr('192.168.1.200', '192.168.1.128/25')); assert.ok(!inCidr('192.168.1.100', '192.168.1.128/25'));
    assert.ok(inCidr('8.8.8.8', '0.0.0.0/0')); assert.ok(inCidr('10.1.1.1', '10.1.1.1'));
    assert.ok(portMatches('80,443', 443)); assert.ok(portMatches('1000-2000', 2000)); assert.ok(!portMatches('22', 23));
  });
});

describe('constants and concept cards', () => {
  it('have no duplicate ids', () => {
    const ev = EVENTS.map((e) => `${e.log}/${e.id}`);
    assert.equal(new Set(ev).size, ev.length);
    assert.equal(new Set(TACTICS.map((t) => t.id)).size, TACTICS.length);
    assert.equal(new Set(TECHNIQUES.map((t) => t.id)).size, TECHNIQUES.length);
    assert.equal(new Set(PORTS.map((p) => `${p.port}/${p.proto}`)).size, PORTS.length);
    assert.equal(new Set(CONCEPTS.map((c) => c.id)).size, CONCEPTS.length);
    assert.deepEqual(Object.keys(LOGON_TYPES), ['2', '3', '10']);
  });
  it('techniques reference known tactics; cards are short', () => {
    for (const t of TECHNIQUES) for (const ta of t.tactics) assert.ok(TACTICS.some((x) => x.id === ta), t.id);
    for (const c of CONCEPTS) assert.ok(c.body.split(/\s+/).length <= 65, `${c.id} is ${c.body.split(/\s+/).length} words`);
  });
});

describe('rule tables', () => {
  it('containment picks exactly one action, each distractor violates a rule', () => {
    const v = bestContainment(['isolate', 'poweroff', 'reimage', 'monitor'], { activeThreat: true });
    assert.equal(v.best, 'isolate');
    assert.deepEqual(v.violations, { poweroff: 'IR-3', reimage: 'IR-3', monitor: 'IR-4' });
    assert.equal(bestContainment(['isolate', 'disable-account'], { activeThreat: true }).best, null);
    assert.deepEqual(lifecycleOrder(['lessons', 'restore', 'isolate', 'memory', 'remove-persist']), ['isolate', 'memory', 'remove-persist', 'restore', 'lessons']);
    // When the containment step itself destroys the evidence (purging a message), evidence comes first.
    assert.deepEqual(lifecycleOrder(['block-ip', 'lessons', 'memory'], { evidenceFirst: true }), ['memory', 'block-ip', 'lessons']);
  });
  it('vulnerability priority follows VM rules', () => {
    const a = priorityScore({ cvss: 7.5, exploited: true, exposure: 'internet', criticality: 'low', falsePositive: false });
    const b = priorityScore({ cvss: 9.8, exploited: false, exposure: 'internet', criticality: 'critical', falsePositive: false });
    const c = priorityScore({ cvss: 9.9, exploited: false, exposure: 'internal', criticality: 'critical', falsePositive: false });
    const d = priorityScore({ cvss: 10, exploited: true, exposure: 'internet', criticality: 'critical', falsePositive: true });
    assert.ok(a > b && b > c && c > d);
    // At the same exposure, known exploitation outranks criticality and a higher CVSS (KEV-first).
    const e = priorityScore({ cvss: 8.1, exploited: true, exposure: 'internal', criticality: 'low', falsePositive: false });
    assert.ok(b > e && e > c);
  });
});

describe('time tracker (injected clock)', () => {
  it('counts active time per task and total', () => {
    let s = initTime(0, 't1');
    s = interact(s, 10_000, 't1');
    s = interact(s, 20_000, 't2');
    s = settle(s, 30_000);
    assert.equal(s.total, 30_000); assert.equal(s.perTask.t1, 20_000); assert.equal(s.perTask.t2, 10_000);
  });
  it('stops counting after 3 minutes without interaction', () => {
    let s = initTime(0, 't1');
    s = settle(s, 10 * 60_000);
    assert.equal(s.total, IDLE_MS);
    s = settle(s, 20 * 60_000);
    assert.equal(s.total, IDLE_MS);
    s = interact(s, 21 * 60_000);
    s = settle(s, 21 * 60_000 + 5000);
    assert.equal(s.total, IDLE_MS + 5000);
  });
  it('pauses while hidden', () => {
    let s = initTime(0, 't1');
    s = setHidden(s, 5000, true);
    s = settle(s, 100_000);
    assert.equal(s.total, 5000);
    s = setHidden(s, 100_000, false);
    s = settle(s, 110_000);
    assert.equal(s.total, 15_000);
  });
  it('a paused PBQ (another one in the mock is active) stops counting until its next interaction', () => {
    let s = initTime(0, 't1');
    s = pause(s, 10_000);
    s = settle(s, 60_000);
    assert.equal(s.total, 10_000);
    s = interact(s, 60_000, 't2');
    s = settle(s, 70_000);
    assert.equal(s.total, 20_000);
    assert.equal(s.perTask.t2, 10_000);
  });
});

describe('toPublic and the sample PBQ', () => {
  it('strips key, hints, explanations, evidence and walkthrough', () => {
    const p = toPublic(SAMPLE_PBQ);
    const text = JSON.stringify(p);
    for (const t of SAMPLE_PBQ.tasks) {
      assert.ok(!text.includes(t.reason)); assert.ok(!text.includes(t.hints[0])); assert.ok(!text.includes(t.takeaway));
      for (const e of Object.values(t.explanations)) assert.ok(!text.includes(e));
    }
    assert.ok(!('walkthrough' in p));
    for (const t of p.tasks) for (const k of ['key', 'hints', 'explanations', 'evidenceRefs', 'reason', 'takeaway', 'plausible', 'more', 'rules']) assert.ok(!(k in t), k);
    assert.equal(toPublicTask(SAMPLE_PBQ.tasks[0]).hintCount, 2);
  });
  it('the sample passes validation', () => {
    assert.deepEqual(validatePbq(SAMPLE_PBQ, { checkDifficulty: false }), []);
  });
});

describe('safety checks', () => {
  it('allow only documentation, RFC1918 and reserved names', () => {
    for (const ip of ['192.0.2.1', '198.51.100.7', '203.0.113.254', '10.1.2.3', '172.16.0.1', '172.31.9.9', '192.168.1.1']) assert.ok(ipAllowed(ip), ip);
    for (const ip of ['8.8.8.8', '172.32.0.1', '1.1.1.1', '192.0.3.1']) assert.ok(!ipAllowed(ip), ip);
    assert.deepEqual(safetyProblems('host 10.0.0.1 at mail.example.com and evil.test and x.example'), []);
    assert.ok(safetyProblems('beacon to google.com').length > 0);
    assert.ok(safetyProblems('dropped malware.exe').length > 0);
    assert.ok(safetyProblems('connect 2001:4860::8888').length > 0);
    assert.deepEqual(safetyProblems('ipv6 2001:db8::5 and time 09:12:33'), []);
  });
});
