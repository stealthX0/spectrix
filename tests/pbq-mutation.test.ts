/**
 * Mutation tests (audit B2): corrupt a key, an IP, a timestamp, an HTTP status, a rule id/verdict, a host or user, or a
 * whole evidence line in generated PBQs and check that the guard's checks catch it. Key corruption must always be
 * caught; the overall catch rate has a floor (some evidence corruptions are semantically neutral, see
 * docs/pbq-audit-mutation.md for the measured rates and the reviewed misses).
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { MUTATIONS, mutationStats } from './pbq-mutants';
import { allTemplates, SEEDS } from './pbq-support';

const templates = await allTemplates();
const seeds = Math.max(3, Math.min(10, Math.round(SEEDS / 30)));
const stats = mutationStats(templates, seeds);

describe('PBQ mutation testing', () => {
  for (const [id, ss] of stats) {
    it(`${id}: every corrupted answer key is caught by the independent solver`, () => {
      const k = ss.find((s) => s.kind === 'key')!;
      assert.ok(k.applied > 0);
      assert.equal(k.caught, k.applied, k.misses.map((m) => `${m.code} ${m.detail}`).slice(0, 3).join('; '));
    });
  }
  it('catches every firewall log verdict that contradicts the rule table', () => {
    // Flipping a rule ROW can be neutral (a shadowed rule never decides anything), so only log-line flips must always
    // be caught: the logged ALLOW/DENY then disagrees with the first-match simulator.
    for (const [id, ss] of stats) {
      if (!id.startsWith('fw-')) continue;
      const logMisses = ss.find((s) => s.kind === 'rule')!.misses.filter((m) => /->/.test(m.detail.split(' => ')[0]));
      assert.deepEqual(logMisses.map((m) => `${m.code} ${m.detail.slice(0, 120)}`), [], id);
    }
  });
  it('overall catch rate of evidence corruption stays above the floor', () => {
    let a = 0; let c = 0;
    for (const ss of stats.values()) for (const s of ss) if (s.kind !== 'key') { a += s.applied; c += s.caught; }
    assert.ok(a > 100, `only ${a} mutants applied`);
    assert.ok(c / a >= MUTATION_FLOOR, `evidence-mutation catch rate ${(100 * c / a).toFixed(1)}% below ${MUTATION_FLOOR * 100}%`);
  });
  it('covers every mutation kind', () => {
    for (const k of MUTATIONS) assert.ok([...stats.values()].some((ss) => ss.find((s) => s.kind === k)!.applied > 0), k);
  });
});

/** Measured after the audit (see docs/pbq-audit-mutation.md); raise it when the checks get stronger. */
const MUTATION_FLOOR = 0.6;
