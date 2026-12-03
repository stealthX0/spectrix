/** Render safety (attack strings render as text), key hygiene before submit, and source scans. */
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { ExhibitViewer } from '../src/pages/pbq/ExhibitViewer';
import { QuestionBody } from '../src/pages/pbq/Questions';
import { TaskCard } from '../src/pages/pbq/TaskCard';
import { toPublicTask } from '../shared/pbq/public';
import { SAMPLE_PBQ } from '../shared/pbq/sample';
import type { Artifact, PublicTask } from '../shared/pbq/types';

const ATTACKS = [`<script>alert(1)</script>`, `"><img src=x onerror=alert(1)>`, `' OR 1=1 --`, `../../../../etc/passwd`, `<svg onload=alert(1)>`, `javascript:alert(1)`];
const noop = () => undefined;

describe('hotspot touch targets (second audit, UI fix U1)', () => {
  it('diagrams keep 44 px boxes on phones: the svg has a 560 px minimum width and no diagram is wider than 700 units', async () => {
    const { TOPIC_LOADERS } = await import('../shared/pbq/registry');
    const { selfCheck } = await import('../shared/pbq/guard');
    const templates = (await TOPIC_LOADERS.firewall()).templates;
    let seen = 0;
    for (const t of templates) for (let seed = 1; seed <= 40; seed++) for (const lv of [1, 2, 3] as const) {
      const { pbq } = selfCheck([t], seed, lv);
      for (const task of pbq?.tasks ?? []) {
        if (task.type !== 'hotspot' || !task.diagram) continue;
        seen++;
        // 560 px × 56 / width ≥ 44 px requires width ≤ 712 units.
        assert.ok(task.diagram.width <= 700, `${t.id} diagram ${task.diagram.width} units wide`);
        if (seen === 1) {
          const html = renderToStaticMarkup(createElement(QuestionBody, { task: toPublicTask(task), onAnswer: noop, disabled: false }));
          assert.ok(/<svg[^>]*min-w-\[560px\]/.test(html) && html.includes('overflow-x-auto'), 'svg keeps its minimum width inside a scroll box');
        }
      }
    }
    assert.ok(seen > 0, 'no hotspot task generated');
  });
});

describe('render safety', () => {
  it('exhibit lines with attack strings render as escaped text', () => {
    const art: Artifact = { id: 'A', kind: 'log', title: `Access log <b>x</b>`, lines: ATTACKS.map((a, i) => `203.0.113.${i + 2} - - "GET /search?q=${a} HTTP/1.1" 200 512`) };
    const html = renderToStaticMarkup(createElement(ExhibitViewer, { artifacts: [art], active: 0, onActive: noop, marks: {}, onMark: noop, fontStep: 2, onFont: noop, wrap: false, onWrap: noop, lineNumbers: true, allowFilter: true }));
    assert.ok(!/<script|<img|<svg|<b>/i.test(html), 'markup leaked');
    assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(html.includes('role="tablist"') && html.includes('aria-selected="true"') && html.includes('aria-controls="pbq-panel-A"'));
  });
  it('options and prompts with attack strings render as text', () => {
    const t: PublicTask = { id: 't1', type: 'single', prompt: `Which payload ${ATTACKS[0]}?`, exhibitRefs: ['A'], points: 1, topic: 'webapp', domain: 'Vulnerability Management', concept: 'xss', options: ATTACKS.map((a, i) => ({ id: `o${i}`, text: a })), hintCount: 2 };
    for (const type of ['single', 'multi', 'order', 'dropdown', 'match'] as const) {
      const task = { ...t, type, rows: type === 'dropdown' || type === 'match' ? [{ id: 'r1', label: ATTACKS[1] }, { id: 'r2', label: ATTACKS[4] }] : undefined };
      const html = renderToStaticMarkup(createElement(QuestionBody, { task, onAnswer: noop, disabled: false }));
      assert.ok(!/<script|<img|<svg/i.test(html), `${type} leaked markup`);
    }
  });
  it('a task card before submit shows no key, explanation or hint text', () => {
    const full = SAMPLE_PBQ.tasks[0];
    const html = renderToStaticMarkup(createElement(TaskCard, {
      task: toPublicTask(full), index: 0, total: 3, mode: 'practice', readOnly: false, flagged: false, hintsUsed: 0, hintTexts: [],
      onAnswer: noop, onReset: noop, onFlag: noop, onConfidence: noop, onHint: noop, onFocusTask: noop,
    }));
    for (const s of [full.reason, full.takeaway, ...full.hints, ...Object.values(full.explanations)]) assert.ok(!html.includes(s.slice(0, 30)), s);
    for (const o of full.options) assert.ok(!html.includes(`"${o.id}"`), `option id ${o.id} in markup`);
    assert.ok(!/correct/i.test(html.replace(/Select 1/g, '')), 'correctness wording before submit');
  });
});

const walk = (dir: string): string[] => readdirSync(dir).flatMap((f) => { const p = join(dir, f); return statSync(p).isDirectory() ? walk(p) : [p]; });

describe('source scans', () => {
  it('shared/pbq has no nondeterministic, DOM or eval calls', () => {
    const bad = /Math\.random|Date\.now|new Date\(\s*\)|\bIntl\b|toLocale|innerHTML|\beval\s*\(|new Function|\bcrypto\b|\bwindow\.[a-z]|\bdocument\.[a-z]/;
    const hits = walk('shared/pbq').filter((f) => f.endsWith('.ts')).flatMap((f) => readFileSync(f, 'utf8').split('\n').map((l, i) => ({ f, i, l })).filter((x) => bad.test(x.l.replace(/\/\/.*$|\/\*.*?\*\/|^\s*\*.*$/g, ''))));
    assert.deepEqual(hits.map((h) => `${h.f}:${h.i + 1}`), []);
  });
  it('PBQ components never build Tailwind class names dynamically or inject HTML', () => {
    const files = [...walk('src/pages/pbq'), 'src/pages/PbqPage.tsx', 'src/lib/pbq/lazy.tsx'].filter((f) => f.endsWith('.tsx') || f.endsWith('.ts'));
    for (const f of files) {
      const src = readFileSync(f, 'utf8');
      assert.ok(!/dangerouslySetInnerHTML|innerHTML|\beval\s*\(|new Function/.test(src), `${f} injects HTML or evals`);
      for (const m of src.matchAll(/className=\{`([^`]*)`\}/g)) assert.ok(!/[a-z0-9\]]-\$\{|\$\{[^}]*\}-[a-z]/.test(m[1]), `${f}: dynamic class in ${m[1].slice(0, 80)}`);
    }
  });
});

describe('button targets and names (second audit, UI fix U2)', () => {
  it('every PBQ button is at least 44 px in both directions', async () => {
    const { readFileSync } = await import('node:fs');
    const ui = readFileSync(new URL('../src/pages/pbq/ui.tsx', import.meta.url), 'utf8');
    assert.match(ui, /inline-flex min-h-11 min-w-11 /);
  });
  it('accessible names contain the visible label (WCAG 2.5.3)', async () => {
    const { readFileSync } = await import('node:fs');
    const read = (f: string) => readFileSync(new URL(`../src/pages/pbq/${f}`, import.meta.url), 'utf8');
    for (const f of ['ExhibitViewer.tsx', 'SettingsDialog.tsx']) {
      assert.match(read(f), /aria-label="A− smaller text"[^\n]*>A−<\/Btn>/);
      assert.match(read(f), /aria-label="A\+ larger text"[^\n]*>A\+<\/Btn>/);
    }
    assert.match(read('RunView.tsx'), /aria-label="Prev task">←<span className="hidden sm:inline"> Prev</);
  });
});
