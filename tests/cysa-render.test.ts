import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { QuestionView, type QuestionViewProps } from '../src/pages/cysa/QuestionView';
import { GridSheet } from '../src/pages/cysa/Overlays';
import type { Question } from '../src/lib/cysa/types';

// A clearly fake question whose every field carries markup that must be shown literally, never parsed.
const EVIL = '<script>alert(1)</script>';
const q: Question = {
  id: 'p1-001', set: 'practice-1', number: 1, stem: `Fake stem ${EVIL}`, question: `Fake question <img src=x onerror=alert(1)>?`,
  code: `GET /?q=${EVIL}&b=%3Cscript%3E HTTP/1.1`, images: [],
  choices: [
    { key: 'A', text: `Fake ${EVIL}` }, { key: 'B', text: 'Fake <b>bold</b>' }, { key: 'C', text: 'Fake C' }, { key: 'D', text: 'Fake D' },
  ],
  correct: ['A'],
  explanations: {
    A: { text: `Right because ${EVIL}`, source: 'appendix' }, B: { text: 'Wrong <i>x</i>', source: 'model' },
    C: { text: 'Wrong C', source: 'model' }, D: { text: 'Wrong D', source: 'notes' },
  },
  objective: null, domain: 1, flags: [], page: 1,
};
const base: QuestionViewProps = { q, position: 6, total: 50, setTitle: 'Fake set', answer: undefined, pending: [] };
const html = (p: Partial<QuestionViewProps> = {}) => renderToStaticMarkup(createElement(QuestionView, { ...base, ...p }));

describe('CySA+ question rendering', () => {
  it('renders question content as text, never as HTML', () => {
    const out = html({ answer: ['B'] });
    assert.ok(!out.includes('<script>'), 'no live script tag');
    assert.ok(!out.includes('<img src=x'), 'no live img tag');
    assert.ok(!out.includes('<b>bold</b>') && !out.includes('<i>x</i>'));
    assert.match(out, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
    assert.match(out, /%3Cscript%3E/);
    assert.match(out, /Fake question &lt;img src=x onerror=alert\(1\)&gt;\?/);
  });
  it('shows progress and keeps explanations hidden until answered', () => {
    const out = html();
    assert.match(out, />7 \/ 50</);
    assert.ok(!out.includes('Why this is'));
    assert.match(out, /role="radiogroup"/);
  });
  it('reveals all four explanations with labels after answering', () => {
    const out = html({ answer: ['B'] });
    assert.equal((out.match(/Why this is correct/g) ?? []).length, 1);
    assert.equal((out.match(/Why this is wrong/g) ?? []).length, 3);
    assert.match(out, /Correct answer/);
    assert.match(out, /Your answer — incorrect/);
  });
  it('states the verdict above the choices once answered', () => {
    assert.match(html({ answer: ['B'] }), /Incorrect — the answer is A/);
    assert.match(html({ answer: ['A'] }), />Correct</);
    assert.ok(!/Incorrect — the answer/.test(html()));
  });
  it('asks for N choices and a Submit on multi-select questions', () => {
    const out = html({ q: { ...q, correct: ['A', 'C'] }, pending: ['A'] });
    assert.match(out, /Select 2/);
    assert.match(out, /role="checkbox"/);
    assert.match(out, /Submit \(1\/2\)/);
  });
  it('marks unanswered questions in review', () => {
    assert.match(html({ review: true }), /You did not answer this question/);
  });
  it('renders a grid tile for every question with labels', () => {
    const states = Array.from({ length: 230 }, (_, i) => (['correct', 'incorrect', 'skipped', 'unvisited'] as const)[i % 4]);
    const out = renderToStaticMarkup(createElement(GridSheet, { states, current: 3, counts: { total: 230, correct: 58, incorrect: 58, skipped: 57, unvisited: 57, unanswered: 114, answered: 116 }, onJump: () => {}, onClose: () => {}, onFinish: () => {} }));
    assert.equal((out.match(/aria-label="Question \d+:/g) ?? []).length, 230);
    assert.match(out, /Question 4: Not seen, current/);
    assert.match(out, /Finish quiz/);
  });
  it('never uses innerHTML or dangerouslySetInnerHTML in the CySA+ UI', () => {
    for (const f of ['../src/pages/CysaStudyPage.tsx', '../src/pages/cysa/QuestionView.tsx', '../src/pages/cysa/Overlays.tsx']) {
      const src = readFileSync(new URL(f, import.meta.url), 'utf8');
      assert.ok(!/dangerouslySetInnerHTML|\.innerHTML\b/.test(src), f);
    }
  });
});
