import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  PASS_THRESHOLD, addActiveTime, answer, bestScores, breakdown, countOptions, counts, finish, goTo, isCorrect, newAttempt, passed,
  pickQuestions, questionState, retryIds, scorePct, seededRandom, toHistory, type Attempt,
} from '../src/lib/cysa/quiz';
import {
  HISTORY_MAX, attemptKey, clearAllProgress, fallbackStore, historyKey, loadAttempt, loadHistory, memoryStore, peekAttempt, recordFinished, saveAttempt,
} from '../src/lib/cysa/store';
import type { ChoiceKey, Question } from '../src/lib/cysa/types';

// Clearly fake fixtures: no content from the real question bank.
const fake = (n: number, correct: ChoiceKey[] = ['A'], extra: Partial<Question> = {}): Question => ({
  id: `d1-${String(n).padStart(3, '0')}`, set: 'domain-1', number: n, stem: null, question: `Fake question ${n}?`, code: null, images: [],
  choices: (['A', 'B', 'C', 'D'] as const).map((key) => ({ key, text: `Fake choice ${key}` })), correct,
  explanations: { A: { text: 'x', source: 'model' }, B: { text: 'x', source: 'model' }, C: { text: 'x', source: 'model' }, D: { text: 'x', source: 'model' } },
  objective: null, domain: 1, flags: [], page: 1, ...extra,
});
const qs = [fake(1, ['A']), fake(2, ['B']), fake(3, ['C', 'D']), fake(4, ['D'])];
const byId = new Map(qs.map((q) => [q.id, q]));
const ids = qs.map((q) => q.id);
const mk = (over: Partial<Attempt> = {}): Attempt => ({ ...newAttempt({ set: 'domain-1', version: 'v1', questionIds: ids, shuffle: false, countKey: 4, now: 1000, id: 'a1' }), ...over });

describe('count options', () => {
  const labels = (n: number) => countOptions(n).map((o) => o.label);
  it('offers fixed options strictly below the total, plus All (N)', () => {
    assert.deepEqual(labels(45), ['All (45)']);
    assert.deepEqual(labels(50), ['All (50)']);
    assert.deepEqual(labels(51), ['50', 'All (51)']);
    assert.deepEqual(labels(100), ['50', 'All (100)']);
    assert.deepEqual(labels(130), ['50', '100', 'All (130)']);
    assert.deepEqual(labels(200), ['50', '100', 'All (200)']);
    assert.deepEqual(labels(250), ['50', '100', '200', 'All (250)']);
    assert.equal(countOptions(250).at(-1)!.count, 250);
  });
});

describe('sampling', () => {
  const pool = Array.from({ length: 250 }, (_, i) => `q${i}`);
  it('samples without duplicates and only from the pool', () => {
    for (let seed = 1; seed < 30; seed++) {
      const s = pickQuestions(pool, 100, true, seededRandom(seed));
      assert.equal(s.length, 100);
      assert.equal(new Set(s).size, 100);
      assert.ok(s.every((x) => pool.includes(x)));
    }
  });
  it('shuffles when asked and keeps source order otherwise', () => {
    assert.deepEqual(pickQuestions(pool, 5, false), ['q0', 'q1', 'q2', 'q3', 'q4']);
    assert.notDeepEqual(pickQuestions(pool, 250, true, seededRandom(7)), pool);
    assert.equal(pickQuestions(pool, 999, true).length, 250);
  });
});

describe('answers, states and scoring', () => {
  it('locks single answers and ignores a second answer', () => {
    let a = answer(mk(), 'd1-001', ['B']);
    a = answer(a, 'd1-001', ['A']);
    assert.deepEqual(a.answers['d1-001'], ['B']);
    assert.equal(questionState(a, qs[0]), 'incorrect');
  });
  it('derives unvisited, skipped, correct and incorrect', () => {
    let a = mk();
    assert.equal(questionState(a, qs[0]), 'skipped', 'the first question is shown on start');
    assert.equal(questionState(a, qs[1]), 'unvisited');
    a = goTo(a, 1);
    assert.equal(questionState(a, qs[1]), 'skipped');
    a = answer(a, 'd1-002', ['B']);
    assert.equal(questionState(a, qs[1]), 'correct');
  });
  it('scores multi-select all-or-nothing and unanswered as incorrect', () => {
    assert.equal(isCorrect(['C'], ['C', 'D']), false);
    assert.equal(isCorrect(['D', 'C'], ['C', 'D']), true);
    let a = answer(mk(), 'd1-001', ['A']);
    a = answer(a, 'd1-003', ['C']); // partial multi-select: wrong
    a = goTo(a, 1);
    const c = counts(a, byId);
    assert.deepEqual({ correct: c.correct, incorrect: c.incorrect, skipped: c.skipped, unvisited: c.unvisited, unanswered: c.unanswered }, { correct: 1, incorrect: 1, skipped: 1, unvisited: 1, unanswered: 2 });
    assert.equal(scorePct(c), 0.25);
  });
  it('builds the retry set from incorrect and unanswered questions in order', () => {
    let a = answer(mk(), 'd1-001', ['A']);
    a = answer(a, 'd1-002', ['C']);
    assert.deepEqual(retryIds(a, byId), ['d1-002', 'd1-003', 'd1-004']);
  });
  it('counts only positive active time and stops after finishing', () => {
    let a = addActiveTime(mk(), 5000);
    a = addActiveTime(a, -10);
    a = finish(a, 9000);
    a = addActiveTime(a, 1000);
    assert.equal(a.activeMs, 5000);
    assert.equal(a.finishedAt, 9000);
  });
  it('has a named, indicative pass threshold', () => {
    assert.equal(PASS_THRESHOLD, 0.83);
    assert.equal(passed(0.83), true);
    assert.equal(passed(0.82), false);
  });
  it('breaks results down with an Untagged bucket', () => {
    const tagged = new Map(qs.map((q, i) => [q.id, { ...q, objective: i < 2 ? '1.2' : null }]));
    const a = answer(mk(), 'd1-001', ['A']);
    const rows = breakdown(a, tagged, 'objective');
    assert.deepEqual(rows.map((r) => [r.label, r.correct, r.total]), [['Objective 1.2', 1, 2], ['Untagged', 0, 2]]);
  });
});

describe('best scores', () => {
  const hist = (pct: number, mode: 'full' | 'retry', countKey: number, finishedAt: number) => ({ attempt: mk({ id: `h${finishedAt}`, mode, countKey, finishedAt }), correct: 0, total: 1, pct });
  it('keeps the best full attempt per question count and ignores retries', () => {
    const best = bestScores([hist(0.5, 'full', 50, 1), hist(0.7, 'full', 50, 2), hist(1, 'retry', 50, 3), hist(0.4, 'full', 250, 4)]);
    assert.equal(best.get(50)!.pct, 0.7);
    assert.equal(best.get(250)!.pct, 0.4);
    assert.equal(best.size, 2);
  });
});

describe('persistence', () => {
  it('saves and resumes an attempt', () => {
    const s = memoryStore();
    const a = answer(goTo(mk(), 2), 'd1-001', ['A']);
    saveAttempt(s, a);
    const l = loadAttempt(s, 'domain-1', 'v1');
    assert.equal(l.status, 'ok');
    assert.deepEqual(l.status === 'ok' && l.attempt, a);
  });
  it('discards an attempt when the data version changed', () => {
    const s = memoryStore();
    saveAttempt(s, mk());
    assert.deepEqual(loadAttempt(s, 'domain-1', 'v2'), { status: 'stale' });
    assert.equal(s.get(attemptKey('domain-1')), null);
  });
  it('survives corrupted or tampered data', () => {
    for (const bad of ['{not json', 'null', '[]', JSON.stringify({ ...mk(), position: 99 }), JSON.stringify({ ...mk(), answers: { 'd1-001': ['Z'] } }), JSON.stringify({ ...mk(), questionIds: ['x', 'x'] })]) {
      const s = memoryStore({ [attemptKey('domain-1')]: bad });
      const l = loadAttempt(s, 'domain-1', 'v1');
      assert.notEqual(l.status, 'ok', bad);
      assert.equal(peekAttempt(s, 'domain-1'), null);
    }
    const s = memoryStore({ [historyKey('domain-1')]: '{"oops":1}' });
    assert.deepEqual(loadHistory(s, 'domain-1'), []);
    const t = memoryStore({ [historyKey('domain-1')]: JSON.stringify([{ attempt: { id: 1 } }, toHistory(finish(mk(), 5), byId)]) });
    assert.equal(loadHistory(t, 'domain-1').length, 1, 'malformed entries are skipped, valid ones kept');
  });
  it('keeps the last 20 finished attempts, newest first, and clears the in-progress slot', () => {
    const s = memoryStore();
    saveAttempt(s, mk());
    for (let i = 0; i < 25; i++) recordFinished(s, toHistory(finish(mk({ id: `a${i}` }), 100 + i), byId));
    const h = loadHistory(s, 'domain-1');
    assert.equal(h.length, HISTORY_MAX);
    assert.equal(h[0].attempt.id, 'a24');
    assert.equal(s.get(attemptKey('domain-1')), null);
  });
  it('keeps past results readable after the data changes', () => {
    const s = memoryStore();
    recordFinished(s, toHistory(finish(mk(), 50), byId));
    assert.equal(loadHistory(s, 'domain-1')[0].attempt.version, 'v1');
  });
  it('keeps working in memory when the browser refuses to store progress', () => {
    const refusing = { ...memoryStore(), set: () => false };
    const s = fallbackStore(refusing);
    assert.equal(s.degraded(), false);
    assert.equal(saveAttempt(s, mk()), false);
    assert.equal(s.degraded(), true);
    assert.equal(loadAttempt(s, 'domain-1', 'v1').status, 'ok', 'the attempt is still there for this tab');
    clearAllProgress(s);
    assert.equal(loadAttempt(s, 'domain-1', 'v1').status, 'none');
  });
  it('clears only CySA+ keys', () => {
    const s = memoryStore({ 'spectrix.cysa.attempt.domain-1': '{}', 'spectrix.cysa.history.domain-2': '[]', 'spectrix.recent.enabled': 'true' });
    assert.equal(clearAllProgress(s), 2);
    assert.deepEqual(Object.keys(s.data), ['spectrix.recent.enabled']);
  });
});
