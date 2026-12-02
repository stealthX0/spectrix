/** PRACTICE quick reference: content comes from the constants tables, and the filter narrows rows. */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { TACTICS } from '../shared/pbq/constants/attack';
import { EVENTS } from '../shared/pbq/constants/windows';
import { filterRef, QUICK_REF } from '../shared/pbq/quickRef';

describe('quick reference', () => {
  it('lists every event ID, the CVSS metrics and the tactic order', () => {
    const ev = QUICK_REF.find((s) => s.id === 'events')!;
    assert.equal(ev.rows.length, EVENTS.length);
    assert.ok(ev.rows.some(([a]) => a === 'Security 4624'));
    const cvss = QUICK_REF.find((s) => s.id === 'cvss')!;
    for (const m of ['AV', 'AC', 'PR', 'UI', 'S']) assert.ok(cvss.rows.some(([a]) => a.includes(`(${m})`)), m);
    assert.deepEqual(QUICK_REF.find((s) => s.id === 'attack')!.rows.map(([, b]) => b), TACTICS.map((t) => t.name));
  });
  it('filters case-insensitively and drops empty sections', () => {
    assert.equal(filterRef('').length, QUICK_REF.length);
    const r = filterRef('LATERAL');
    assert.equal(r.length, 1);
    assert.deepEqual(r[0].rows.map(([, b]) => b), ['Lateral Movement']);
    assert.deepEqual(filterRef('no such thing'), []);
  });
  it('constants keep unique log/id pairs', () => {
    const keys = EVENTS.map((e) => `${e.log}/${e.id}`);
    assert.equal(new Set(keys).size, keys.length);
  });
  it('renders as text inside a dialog', async () => {
    const { QuickRef } = await import('../src/pages/pbq/QuickRef');
    const html = renderToStaticMarkup(createElement(QuickRef, { onClose: () => undefined }));
    assert.ok(html.includes('Quick reference') && html.includes('4624') && html.includes('Reconnaissance'));
  });
});
