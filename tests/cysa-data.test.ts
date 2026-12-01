import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { OBJECTIVE_NAMES, SET_IDS, type SetFile, type SetIndex } from '../src/lib/cysa/types';
import { noiseIn, skewedKeys, validateSet } from '../src/lib/cysa/validate';

// The generated question data lives in src/data/cysa/. When it is installed, every set must pass the Stage A schema
// checks; on a fresh clone the tests are skipped, not failed. Only counts and ids are ever printed, never question text.
const DIR = new URL('../src/data/cysa/', import.meta.url);
const installed = existsSync(new URL('index.json', DIR));

describe('CySA+ question data', { skip: installed ? false : 'question data not installed (src/data/cysa/ is missing)' }, () => {
  const index = installed ? (JSON.parse(readFileSync(new URL('index.json', DIR), 'utf8')) as SetIndex) : { generated: '', sets: [] };
  it('has an index entry for every set', () => {
    assert.deepEqual(index.sets.map((s) => s.set).sort(), [...SET_IDS].sort());
  });
  for (const set of SET_IDS) {
    it(`${set} passes the schema checks`, () => {
      const data = JSON.parse(readFileSync(new URL(`${set}.json`, DIR), 'utf8')) as SetFile;
      const entry = index.sets.find((s) => s.set === set)!;
      const errs = validateSet(data, { expectedCount: entry.count });
      assert.deepEqual(errs, [], `${errs.length} problems`);
      assert.equal(data.version, entry.version, 'index version matches the set');
      assert.deepEqual(skewedKeys(data), [], 'no answer letter above 40%');
      for (const q of data.questions) if (q.objective) assert.ok(OBJECTIVE_NAMES[q.objective], `${q.id} objective ${q.objective} has a name`);
      for (const q of data.questions) for (const name of q.images) assert.ok(existsSync(new URL(`img/${name}`, DIR)), `${q.id} image ${name}`);
    });
  }
});

describe('CySA+ objectives', () => {
  it('names all 15 CS0-003 objectives', () => {
    assert.deepEqual(Object.keys(OBJECTIVE_NAMES), ['1.1', '1.2', '1.3', '1.4', '1.5', '2.1', '2.2', '2.3', '2.4', '2.5', '3.1', '3.2', '3.3', '4.1', '4.2']);
  });
});

describe('CySA+ validator', () => {
  it('reports leftover PDF noise and schema problems on a fake set', () => {
    assert.equal(noiseIn('Nation-­state'), 'soft hyphen');
    assert.equal(noiseIn('Chapter 1 ■ Domain'), 'page-header bullet');
    assert.equal(noiseIn('A plain sentence.'), null);
    const bad = { set: 'domain-1', title: 't', version: 'v', questions: [{ id: 'd1-001', set: 'domain-1', number: 2, stem: null, question: 'Fake?', code: null, images: [], choices: [{ key: 'A', text: 'x' }], correct: ['E'], explanations: {}, objective: '9', domain: 1, flags: [], page: 1 }] } as unknown as SetFile;
    const errs = validateSet(bad, { expectedCount: 2 }).join('\n');
    for (const want of ['expected 2 questions', 'not contiguous', 'exactly 4 choices', 'correct key E', 'missing explanation for A', 'bad objective']) assert.match(errs, new RegExp(want));
  });
  it('accepts a numbering gap only where the set lists the question as excluded', () => {
    const q = (n: number) => ({ id: `d1-00${n}`, set: 'domain-1', number: n, stem: null, question: 'Fake?', code: null, images: [], choices: (['A', 'B', 'C', 'D'] as const).map((key) => ({ key, text: 'x' })), correct: ['A'], explanations: Object.fromEntries((['A', 'B', 'C', 'D'] as const).map((k) => [k, { text: 'x', source: 'model' }])), objective: null, domain: 1, flags: [], page: 1 });
    const gap = { set: 'domain-1', title: 't', version: 'v', questions: [q(1), q(3)] } as unknown as SetFile;
    assert.match(validateSet(gap).join('\n'), /not contiguous/);
    assert.deepEqual(validateSet({ ...gap, excluded: [2] }, { expectedCount: 2 }), []);
  });
});
