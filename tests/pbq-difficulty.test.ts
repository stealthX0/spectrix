/** Difficulty audit (review 3): cross-task leaks, blind heuristics and structure metrics, on small inline fixtures. */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { blindScores, crossTaskLeakProblems, distinguishingFacts, heuristicFraction, structureOf } from '../shared/pbq/audit/difficulty';
import type { Artifact, GeneratedPbq, Task } from '../shared/pbq/types';

function task(id: string, prompt: string, options: string[], keyIdx: number[], extra: Partial<Task> = {}): Task {
  const opts = options.map((text, i) => ({ id: `${id}-o${i}`, text }));
  return {
    id, type: keyIdx.length > 1 ? 'multi' : 'single', prompt, exhibitRefs: ['A'], points: 1, topic: 'siem', domain: 'Security Operations',
    concept: 'log-correlation', options: opts, key: { ids: keyIdx.map((i) => opts[i].id) }, explanations: {}, reason: 'r', takeaway: 't',
    hints: ['h1', 'h2'], evidenceRefs: [], selectCount: keyIdx.length > 1 ? keyIdx.length : undefined, ...extra,
  };
}

const art = (id: string, title: string, lines: string[], extra: Partial<Artifact> = {}): Artifact => ({ id, kind: 'log', title, lines, ...extra });

function pbq(tasks: Task[], artifacts: Artifact[]): GeneratedPbq {
  return {
    code: 'x@1/1/2', templateIds: ['x'], seed: 1, level: 2, title: 'T', intro: 'I', context: 'C', variant: 'v', artifacts, tasks,
    walkthrough: [], targetMinutes: [8, 12], fingerprint: [], metas: [{ falsePositives: 1, mixedFormat: false }],
  };
}

describe('cross-task leaks', () => {
  const src = task('src', 'Which source IP attacked the host?', ['192.0.2.10', '198.51.100.7', '10.1.1.5'], [0]);

  it('flags a later prompt that names the answer', () => {
    const next = task('next', 'Block 192.0.2.10 at the edge. Which rule change does that?', ['Rule 4', 'Rule 7', 'Rule 9'], [0]);
    assert.match(crossTaskLeakProblems([src, next]).join('\n'), /task next prompt names "192\.0\.2\.10", the answer to task src/);
  });

  it('flags later options that name the answer and none of the distractors', () => {
    const next = task('next', 'What should the analyst do first?', ['Block 192.0.2.10 and disable the account', 'Reimage the host', 'Monitor only'], [0]);
    assert.match(crossTaskLeakProblems([src, next]).join('\n'), /task next options name "192\.0\.2\.10"/);
  });

  it('allows a later task that lists every candidate (the answer among the distractors)', () => {
    const cls = task('cls', 'Classify 192.0.2.10, 198.51.100.7 and 10.1.1.5 by the rule in Exhibit B.', ['a', 'b', 'c'], [0]);
    const pick = task('pick', 'Which source should be blocked?', ['192.0.2.10', '198.51.100.7'], [0]);
    assert.deepEqual(crossTaskLeakProblems([src, cls, pick]).filter((p) => p.includes('answer to task src')), []);
  });

  it('allows a neutral reference to an earlier finding', () => {
    const next = task('next', 'For the source you identified in Task 1, what should the analyst do first?', ['Block the source', 'Reimage the host', 'Monitor only'], [0]);
    assert.deepEqual(crossTaskLeakProblems([src, next]), []);
  });

  it('flags a later prompt quoting a prose key verbatim', () => {
    const tech = task('tech', 'Which technique is this?', ['Password spraying across many accounts', 'Brute-force guessing against one account', 'Kerberoasting of tickets'], [0]);
    const later = task('later', 'Given password spraying across many accounts, which control fits?', ['Lockout', 'MFA', 'WAF'], [1]);
    assert.match(crossTaskLeakProblems([tech, later]).join('\n'), /quotes the answer to task tech/);
  });

  it('distinguishing facts are only the values the key alone carries', () => {
    const t = task('t', 'Which pair?', ['10.0.0.1 to 192.0.2.10', '10.0.0.1 to 198.51.100.7'], [0]);
    assert.deepEqual(distinguishingFacts(t).map((f) => f.value), ['192.0.2.10']);
  });
});

describe('blind heuristics', () => {
  const A = art('A', 'Firewall log', ['10:00:01 deny 192.0.2.10', '10:00:02 deny 192.0.2.10', '10:00:03 deny 192.0.2.10', '10:00:04 allow 10.1.1.5']);

  it('frequency picks the value that appears most in the exhibits', () => {
    const t = task('t', 'Which source was denied repeatedly?', ['192.0.2.10', '10.1.1.5', '198.51.100.7'], [0]);
    const p = pbq([t], [A]);
    assert.equal(heuristicFraction('frequency', t, { exhibits: A.lines.join('\n'), others: () => '' }), 1);
    assert.ok(blindScores(p).best.score >= 0.99);
  });

  it('random sits near chance for a single-answer task', () => {
    const t = task('t', 'Which?', ['a1', 'b2', 'c3', 'd4'], [2]);
    const f = heuristicFraction('random', t, { exhibits: '', others: () => '' });
    assert.ok(f > 0.1 && f < 0.4, String(f));
  });

  it('longest catches a key that is the only detailed option', () => {
    const t = task('t', 'Which action?', ['Isolate', 'Disable the account, block the address and revoke the sessions', 'Wait', 'Patch'], [1]);
    assert.equal(heuristicFraction('longest', t, { exhibits: '', others: () => '' }), 1);
  });

  it('terminal tasks earn nothing blind', () => {
    const t = { ...task('t', 'How many lines match?', [], []), type: 'terminal' as const, key: { text: '42' } };
    assert.equal(heuristicFraction('frequency', t, { exhibits: '', others: () => '' }), 0);
  });

  it('is deterministic', () => {
    const t = task('t', 'Which?', ['a1', 'b2', 'c3', 'd4', 'e5'], [1, 3]);
    const p = pbq([t], [A]);
    assert.deepEqual(blindScores(p), blindScores(p));
  });
});

describe('structure', () => {
  it('counts exhibits, signal, correlation and reference tasks', () => {
    const A = art('A', 'Proxy log', ['l1', 'l2', 'l3', 'l4', 'l5', 'l6', 'l7', 'l8', 'l9', 'l10']);
    const B = art('B', 'EDR timeline', ['b1', 'b2', 'b3', 'b4']);
    const C = art('C', 'Approved administrative tools', ['t1', 't2', 't3'], { kind: 'table', role: 'reference' });
    const t1 = task('t1', 'Which host?', ['x', 'y', 'z'], [0], { evidenceRefs: [{ artifactId: 'A', lines: [2] }, { artifactId: 'C', lines: [2] }] });
    const t2 = task('t2', 'Which time?', ['x', 'y', 'z'], [0], { evidenceRefs: [{ artifactId: 'A', lines: [3] }] });
    const s = structureOf(pbq([t1, t2], [A, B, C]));
    assert.equal(s.exhibits, 3);
    assert.equal(s.correlation, 1);
    assert.equal(s.reference, 1);
    assert.equal(s.hasReference, true);
    assert.equal(s.referenceLast, true);
    assert.equal(s.maxLines, 10);
    // Signal counts evidence exhibits only (the reference exhibit is context): 2 cited lines (A:2, A:3) over 10 + 4.
    assert.ok(Math.abs(s.signal - 2 / 14) < 1e-9, String(s.signal));
  });
});
