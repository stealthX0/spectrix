import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { memoryKV, readSlot, clearAll, withFallback } from '../shared/pbq/storage';
import { AGGREGATES, ATTEMPTS, ATTEMPT_CAP, CONCEPT_SLOT, adaptiveSuggestion, applyConcepts, confidenceBuckets, saveAttempt, weakConcepts, type Attempt } from '../shared/pbq/progress';
import { exportProgress, importProgress } from '../shared/pbq/importExport';
import { DRAFT_TTL, loadDraft, newRun, runReducer, saveDraft } from '../shared/pbq/run';
import { pbqReducer, initPbqState } from '../shared/pbq/state';
import { addFlag, contentVersion, FLAGS, fingerprintCollides, NOTE_MAX, SETTINGS, DEFAULT_SETTINGS } from '../shared/pbq/lists';
import { PBQ_KEYS } from '../shared/pbq/storeKeys';

let n = 0;
const att = (over: Partial<Attempt> = {}): Attempt => ({
  id: `att-${String(++n).padStart(4, '0')}`, at: 1_000_000 + n * 1000, code: 'siem-auth@1/5/2', topic: 'siem', templateIds: ['siem-auth'], versions: [1], seed: 5,
  level: 2, mode: 'practice', isReplay: false, earned: 1, possible: 2, pct: 0.5, elapsedMs: 1000,
  tasks: [
    { id: 'src', topic: 'siem', domain: 'Security Operations', concept: 'brute-force-success', earned: 1, points: 1, correct: true },
    { id: 'class', topic: 'siem', domain: 'Security Operations', concept: 'false-positive-triage', earned: 0, points: 1, correct: false, confidence: 'sure' },
  ],
  ...over,
});

describe('attempt storage', () => {
  it('saving the same attempt twice is idempotent', () => {
    const kv = memoryKV();
    const a = att();
    assert.equal(saveAttempt(kv, a).saved, true);
    assert.equal(saveAttempt(kv, a).duplicate, true);
    assert.equal(readSlot(kv, ATTEMPTS).length, 1);
    assert.equal(readSlot(kv, AGGREGATES).topics.siem?.count, 1);
  });
  it('aggregates survive the attempt cap', () => {
    const kv = memoryKV();
    for (let i = 0; i < ATTEMPT_CAP + 25; i++) saveAttempt(kv, att());
    assert.equal(readSlot(kv, ATTEMPTS).length, ATTEMPT_CAP);
    assert.equal(readSlot(kv, AGGREGATES).topics.siem?.count, ATTEMPT_CAP + 25);
    assert.equal(readSlot(kv, AGGREGATES).topics.siem?.last.length, 20);
  });
  it('replays are saved but excluded from aggregates, concepts and adaptive difficulty', () => {
    const kv = memoryKV();
    saveAttempt(kv, att({ isReplay: true }));
    assert.equal(readSlot(kv, ATTEMPTS).length, 1);
    assert.deepEqual(readSlot(kv, AGGREGATES).topics, {});
    assert.deepEqual(readSlot(kv, CONCEPT_SLOT), {});
    assert.equal(adaptiveSuggestion([att({ pct: 0.9 }), att({ pct: 0.95, isReplay: true })]), null);
  });
  it('credits each task to its own topic and domain (mixed)', () => {
    const kv = memoryKV();
    const a = att({ topic: 'mixed', tasks: [
      { id: 's1-a', topic: 'phishing', domain: 'Incident Response and Management', concept: 'email-auth', earned: 1, points: 1, correct: true },
      { id: 's2-a', topic: 'windows', domain: 'Security Operations', concept: 'persistence', earned: 0, points: 1, correct: false },
    ] });
    saveAttempt(kv, a);
    const g = readSlot(kv, AGGREGATES);
    assert.equal(g.topics.phishing?.sum, 1); assert.equal(g.topics.windows?.sum, 0);
    assert.equal(g.domains['Incident Response and Management']?.count, 1);
  });
  it('handles QuotaExceeded by trimming the oldest attempts', () => {
    const kv = memoryKV({}, 6000);
    let trimmed = 0;
    for (let i = 0; i < 40; i++) { const r = saveAttempt(kv, att()); trimmed += r.trimmed; assert.equal(r.failed, false); }
    const list = readSlot(kv, ATTEMPTS);
    assert.ok(trimmed > 0 && list.length < 40);
    assert.equal(list[list.length - 1].id, `att-${String(n).padStart(4, '0')}`);
  });
  it('falls back to memory when storage throws', () => {
    const broken = { get: () => { throw new Error('x'); }, set: () => { throw new Error('x'); }, remove: () => { throw new Error('x'); }, keys: () => { throw new Error('x'); } };
    const kv = withFallback(broken as never);
    saveAttempt(kv, att());
    assert.equal(readSlot(kv, ATTEMPTS).length, 1);
    assert.equal(kv.degraded(), true);
  });
  it('clearAll removes only PBQ keys', () => {
    const kv = memoryKV({ 'spectrix.cysa.x': '1', [PBQ_KEYS.flags]: '[]', [PBQ_KEYS.settings]: '{}' });
    assert.equal(clearAll(kv), 2);
    assert.deepEqual(kv.keys(), ['spectrix.cysa.x']);
  });
});

describe('concept weights and adaptive difficulty', () => {
  it('miss +1 capped at 5, correct halves, below 0.1 resets', () => {
    let w: Record<string, number> = {};
    const miss = att({ tasks: [{ id: 'x', topic: 'siem', domain: 'Security Operations', concept: 'beaconing', earned: 0, points: 1, correct: false }] });
    const hit = att({ tasks: [{ id: 'x', topic: 'siem', domain: 'Security Operations', concept: 'beaconing', earned: 1, points: 1, correct: true }] });
    for (let i = 0; i < 7; i++) w = applyConcepts(w, miss);
    assert.equal(w.beaconing, 5);
    w = applyConcepts(w, hit); assert.equal(w.beaconing, 2.5);
    w = { beaconing: 0.15 }; w = applyConcepts(w, hit); assert.equal(w.beaconing, 0);
    assert.deepEqual(weakConcepts({ a: 1, b: 0.9, c: 3 }).map((x) => x.id), ['c', 'a']);
  });
  it('suggests up after two >85% and down after two <50% at the same level', () => {
    assert.deepEqual(adaptiveSuggestion([att({ pct: 0.9 }), att({ pct: 0.86 })]), { kind: 'up', level: 3 });
    assert.deepEqual(adaptiveSuggestion([att({ pct: 0.4 }), att({ pct: 0.2 })]), { kind: 'down', level: 1 });
    assert.equal(adaptiveSuggestion([att({ pct: 0.9, level: 1 }), att({ pct: 0.9 })]), null);
    assert.equal(adaptiveSuggestion([att({ pct: 0.9 }), att({ pct: 0.9, mode: 'mock' })]), null);
    assert.equal(adaptiveSuggestion([att({ pct: 0.9, level: 3 }), att({ pct: 0.9, level: 3 })]), null);
  });
  it('separates confident-but-wrong and unsure-but-right', () => {
    const b = confidenceBuckets([
      { id: 'a', topic: 'siem', domain: 'Security Operations', concept: 'x', earned: 0, points: 1, correct: false, confidence: 'sure' },
      { id: 'b', topic: 'siem', domain: 'Security Operations', concept: 'x', earned: 1, points: 1, correct: true, confidence: 'unsure' },
      { id: 'c', topic: 'siem', domain: 'Security Operations', concept: 'x', earned: 0, points: 1, correct: false },
    ]);
    assert.deepEqual(b.confidentWrong.map((t) => t.id), ['a']); assert.deepEqual(b.unsureRight.map((t) => t.id), ['b']);
  });
});

describe('import / export', () => {
  it('merge adds only unseen attempts and recomputes aggregates (imported aggregates ignored)', () => {
    const src = memoryKV(); const a1 = att(); const a2 = att();
    saveAttempt(src, a1); saveAttempt(src, a2);
    const exported = JSON.parse(exportProgress(src, 5));
    exported.aggregates.topics.siem.count = 999;
    const dst = memoryKV(); saveAttempt(dst, a1);
    const r = importProgress(dst, JSON.stringify(exported), 'merge');
    assert.deepEqual(r, { ok: true, added: 1, skipped: 1, rejected: 0 });
    assert.equal(readSlot(dst, ATTEMPTS).length, 2);
    assert.equal(readSlot(dst, AGGREGATES).topics.siem?.count, 2);
    const again = importProgress(dst, JSON.stringify(exported), 'merge');
    assert.ok(again.ok && again.added === 0);
    assert.equal(readSlot(dst, AGGREGATES).topics.siem?.count, 2);
  });
  it('replace uses the imported aggregates', () => {
    const src = memoryKV(); saveAttempt(src, att());
    const exported = JSON.parse(exportProgress(src, 5));
    exported.aggregates.topics.siem.count = 42;
    const dst = memoryKV(); saveAttempt(dst, att()); saveAttempt(dst, att());
    assert.ok(importProgress(dst, JSON.stringify(exported), 'replace').ok);
    assert.equal(readSlot(dst, ATTEMPTS).length, 1);
    assert.equal(readSlot(dst, AGGREGATES).topics.siem?.count, 42);
  });
  it('rejects bad files and never pollutes prototypes', () => {
    const kv = memoryKV();
    assert.equal(importProgress(kv, 'nope', 'merge').ok, false);
    assert.equal(importProgress(kv, JSON.stringify({ format: 'other' }), 'merge').ok, false);
    assert.equal(importProgress(kv, 'x'.repeat(1_000_001), 'merge').ok, false);
    const evil = `{"format":"spectrix-pbq-progress","version":1,"attempts":[{"__proto__":{"polluted":1},"id":"zzzz-1"}],"aggregates":{"topics":{"__proto__":{"polluted":1}},"domains":{}},"concepts":{"__proto__":{"polluted":1},"constructor":2}}`;
    const r = importProgress(kv, evil, 'replace');
    assert.ok(r.ok && r.rejected === 1);
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
    assert.deepEqual(Object.keys(readSlot(kv, CONCEPT_SLOT)), []);
    const extra = JSON.parse(exportProgress(memoryKV(), 1));
    extra.attempts = [{ ...att(), evil: '<script>' }];
    importProgress(kv, JSON.stringify(extra), 'merge');
    assert.ok(!JSON.stringify(readSlot(kv, ATTEMPTS)).includes('<script>'));
  });
  it('rejects attempts with out-of-range scores or an unreadable code', () => {
    const file = (attempts: unknown[]) => JSON.stringify({ ...JSON.parse(exportProgress(memoryKV(), 1)), attempts });
    const bad = [att({ pct: 7 }), att({ earned: 5, possible: 2 }), att({ elapsedMs: -1 }), att({ code: 'not a code' }),
      att({ tasks: [{ id: 'src', topic: 'siem', domain: 'Security Operations', concept: 'brute-force-success', earned: 3, points: 1, correct: true }] })];
    const kv = memoryKV();
    const r = importProgress(kv, file([...bad, att()]), 'merge');
    assert.ok(r.ok && r.added === 1 && r.rejected === bad.length);
  });
});

describe('drafts and runs', () => {
  const version = (id: string) => (id === 'siem-auth' ? 1 : undefined);
  const mkRun = () => newRun('run-0001', 'practice', 2, [{ code: 'siem-auth@1/5/2', topic: 'siem', isReplay: false, fromEntered: false }], ['att-x001']);
  it('round-trips answers, marks, scratchpad, flags, hints and time', () => {
    const kv = memoryKV();
    let run = mkRun();
    run = runReducer(run, { type: 'pbq', action: { type: 'answer', taskId: 'src', answer: { ids: ['ip-att'] } } });
    run = runReducer(run, { type: 'pbq', action: { type: 'hint', taskId: 'src', max: 2 } });
    run = runReducer(run, { type: 'pbq', action: { type: 'mark', artifactId: 'A', line: 4 } });
    run = runReducer(run, { type: 'pbq', action: { type: 'scratch', text: 'note' } });
    run = runReducer(run, { type: 'pbq', action: { type: 'flag', taskId: 'tech' } });
    run = runReducer(run, { type: 'time', index: 0, total: 5000, perTask: { src: 5000 } });
    saveDraft(kv, run, { 'siem-auth': 1 }, 1000);
    const l = loadDraft(kv, 2000, version);
    assert.equal(l.kind, 'ok');
    if (l.kind === 'ok') assert.deepEqual(l.draft.run, run);
  });
  it('hints survive reset and restore', () => {
    const kv = memoryKV();
    let run = mkRun();
    run = runReducer(run, { type: 'pbq', action: { type: 'hint', taskId: 'src', max: 2 } });
    run = runReducer(run, { type: 'pbq', action: { type: 'reset', taskId: 'src' } });
    saveDraft(kv, run, { 'siem-auth': 1 }, 0);
    const l = loadDraft(kv, 10, version);
    assert.ok(l.kind === 'ok' && l.draft.run.states[0].hints.src === 1);
  });
  it('expires after 24 hours and discards a version mismatch with a reason', () => {
    const kv = memoryKV();
    saveDraft(kv, mkRun(), { 'siem-auth': 1 }, 0);
    assert.equal(loadDraft(kv, DRAFT_TTL + 1, version).kind, 'discarded');
    assert.equal(loadDraft(kv, 0, version).kind, 'none');
    saveDraft(kv, mkRun(), { 'siem-auth': 1 }, 0);
    const l = loadDraft(kv, 10, () => 2);
    assert.ok(l.kind === 'discarded' && /version 1/.test(l.reason));
    assert.equal(kv.get(PBQ_KEYS.draft), null);
  });
  it('submit is idempotent and makes the PBQ read-only', () => {
    let s = initPbqState('c', 'practice', 'a1');
    s = pbqReducer(s, { type: 'answer', taskId: 't', answer: { ids: ['x'] } });
    s = pbqReducer(s, { type: 'submit' });
    const after = pbqReducer(pbqReducer(s, { type: 'answer', taskId: 't', answer: { ids: ['y'] } }), { type: 'submit' });
    assert.deepEqual(after, s);
    assert.deepEqual(pbqReducer(s, { type: 'hint', taskId: 't', max: 2 }), s);
    assert.deepEqual(pbqReducer(s, { type: 'reset', taskId: 't' }), s);
  });
  it('hints are refused outside practice and capped at the hint count', () => {
    let s = initPbqState('c', 'exam', 'a1');
    s = pbqReducer(s, { type: 'hint', taskId: 't', max: 2 });
    assert.deepEqual(s.hints, {});
    let p = initPbqState('c', 'practice', 'a1');
    for (let i = 0; i < 5; i++) p = pbqReducer(p, { type: 'hint', taskId: 't', max: 2 });
    assert.equal(p.hints.t, 2);
  });
  it('mock runs submit every PBQ at once and use exam rules', () => {
    let r = newRun('mock-0001', 'mock', 2, [
      { code: 'a1@1/1/2', topic: 'siem', isReplay: false, fromEntered: false },
      { code: 'b1@1/2/2', topic: 'vuln', isReplay: false, fromEntered: false },
      { code: 'c1@1/3/2', topic: 'firewall', isReplay: false, fromEntered: false },
    ], ['m-a', 'm-b', 'm-c']);
    assert.ok(r.states.every((s) => s.mode === 'exam'));
    r = runReducer(r, { type: 'item', index: 2 }); assert.equal(r.index, 2);
    r = runReducer(r, { type: 'review' }); assert.equal(r.phase, 'review');
    r = runReducer(r, { type: 'item', index: 0 }); assert.equal(r.phase, 'answering');
    r = runReducer(r, { type: 'submit-all' });
    assert.ok(r.states.every((s) => s.submitted)); assert.equal(r.phase, 'done');
    assert.deepEqual(runReducer(r, { type: 'submit-all' }), r);
  });
});

describe('lists and settings', () => {
  it('stores the report category and content version; older reports read as bad questions', () => {
    const kv = memoryKV();
    addFlag(kv, { id: 'f2', at: 2, code: 'win-ps@3/7/2', taskId: 't', taskText: 'x', answer: 'a', key: 'b', note: 'wrong event id', category: 'inaccuracy', content: contentVersion('win-ps@3/7/2') });
    kv.set(PBQ_KEYS.flags, JSON.stringify({ v: 1, data: [...readSlot(kv, FLAGS), { id: 'old', at: 1, code: 'siem-auth@1/1/1', taskId: 't', taskText: 'x', answer: 'a', key: 'b', note: '', category: '<script>' }] }));
    const flags = readSlot(kv, FLAGS);
    assert.equal(flags[0].category, 'inaccuracy');
    assert.equal(flags[0].content, 'win-ps v3');
    assert.equal(flags[1].category, 'bad-question');
    assert.equal(flags[1].content, 'siem-auth v1');
    assert.equal(contentVersion('siem-auth@3+win-ps@2/5/1'), 'siem-auth v3 + win-ps v2');
    assert.equal(contentVersion('garbage'), '');
  });
  it('caps report notes and validates settings', () => {
    const kv = memoryKV();
    addFlag(kv, { id: 'f1', at: 1, code: 'siem-auth@1/1/1', taskId: 't', taskText: 'x', answer: 'a', key: 'b', note: 'n'.repeat(2000), category: 'bad-question', content: 'siem-auth v1' });
    assert.equal(readSlot(kv, FLAGS)[0].note.length, NOTE_MAX);
    kv.set(PBQ_KEYS.settings, JSON.stringify({ v: 1, data: { fontStep: 99, mode: 'god', wrap: true } }));
    const s = readSlot(kv, SETTINGS);
    assert.equal(s.fontStep, DEFAULT_SETTINGS.fontStep); assert.equal(s.mode, 'practice'); assert.equal(s.wrap, true);
  });
  it('fingerprint collisions need shared hosts or ranges', () => {
    const recent = [{ templateId: 'x', parts: ['siem-auth:spray', 'web-01', '203.0.113.4', 'amara.okafor'] }];
    assert.ok(fingerprintCollides(recent, ['siem-auth:spray', 'web-01', '203.0.113.4', 'zoe.keller']));
    assert.ok(!fingerprintCollides(recent, ['siem-auth:spray', 'app-02', '192.0.2.9', 'zoe.keller']));
  });
});

describe('storage refused: the UI is told (second audit, UI fix U3)', () => {
  const full = { get: () => null, set: () => 'quota' as const, remove: () => {}, keys: () => [] as string[] };
  it('saveAttempt reports failed when nothing can be trimmed to make room', () => {
    const r = saveAttempt(withFallback(full), att());
    assert.equal(r.saved, false);
    assert.equal(r.failed, true);
  });
  it('saveDraft reports a non-ok result when storage is full', () => {
    assert.equal(saveDraft(withFallback(full), newRun('run-q', 'practice', 2, [{ code: 'siem-auth@1/5/2', topic: 'siem', isReplay: false, fromEntered: false }], ['att-q']), {}, 1), 'quota');
  });
  it('the lab hook turns failed saves into a visible warning and the debrief names a lost attempt', async () => {
    const { readFileSync } = await import('node:fs');
    const lab = readFileSync(new URL('../src/pages/pbq/useLab.ts', import.meta.url), 'utf8');
    assert.match(lab, /noteSave\(saveDraft\(/);
    assert.match(lab, /saveFailed = o\.failed \|\| saveFailed/);
    const page = readFileSync(new URL('../src/pages/PbqPage.tsx', import.meta.url), 'utf8');
    assert.match(page, /lab\.storageWarning && \(\s*<p role="status"/);
    const debrief = readFileSync(new URL('../src/pages/pbq/Debrief.tsx', import.meta.url), 'utf8');
    assert.match(debrief, /res\.saveFailed && /);
  });
});

describe('whole-PBQ reset (D3)', () => {
  it('clears answers, confidence and flags and returns to task 1; keeps hints, marks and scratch; no-op after submit', async () => {
    const { initPbqState, pbqReducer } = await import('../shared/pbq/state');
    let s = initPbqState('X', 'practice', 'a1');
    s = pbqReducer(s, { type: 'answer', taskId: 't1', answer: { ids: ['o1'] } as never });
    s = pbqReducer(s, { type: 'flag', taskId: 't1' });
    s = pbqReducer(s, { type: 'confidence', taskId: 't1', value: 'sure' });
    s = pbqReducer(s, { type: 'hint', taskId: 't1', max: 2 });
    s = pbqReducer(s, { type: 'mark', artifactId: 'A', line: 3 });
    s = pbqReducer(s, { type: 'scratch', text: 'note' });
    s = pbqReducer(s, { type: 'goto', index: 2, count: 4 });
    const r = pbqReducer(s, { type: 'reset-all' });
    assert.deepEqual(r.answers, {}); assert.deepEqual(r.confidence, {}); assert.deepEqual(r.flags, []); assert.equal(r.active, 0);
    assert.deepEqual(r.hints, { t1: 1 }); assert.deepEqual(r.marks, { A: [3] }); assert.equal(r.scratch, 'note');
    const done = pbqReducer(s, { type: 'submit' });
    assert.deepEqual(pbqReducer(done, { type: 'reset-all' }).answers, done.answers);
  });
});
