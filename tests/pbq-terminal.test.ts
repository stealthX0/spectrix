/** Simulated terminal: command subset, limits, typed-answer scoring, validation, draft restore and safe rendering. */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { QuestionBody } from '../src/pages/pbq/Questions';
import { serialize } from '../shared/pbq/code';
import { keysEqual } from '../shared/pbq/guard';
import { cleanDraft } from '../shared/pbq/run';
import { isAnswered, taskFraction } from '../shared/pbq/scoring';
import { fileName, normalizeAnswer, runCommand, TERM_LIMITS, tokenize } from '../shared/pbq/terminal';
import type { Artifact, PublicTask, Task } from '../shared/pbq/types';
import { validateTask } from '../shared/pbq/validate';

const FILES = [
  { name: 'exhibit_a.txt', lines: ['10.0.0.5 GET /a 200', '10.0.0.6 GET /b 404', '10.0.0.5 GET /c 200', '10.0.0.7 POST /login 302', '10.0.0.5 GET /a 200'] },
  { name: 'exhibit_b.txt', lines: ['host,role', 'web1,frontend', 'db1,database'] },
];
const run = (cmd: string) => runCommand(cmd, FILES);

describe('terminal commands', () => {
  it('tokenizes quotes and rejects unclosed ones', () => {
    assert.deepEqual(tokenize(`grep -i "a b" 'c|d' e`), ['grep', '-i', 'a b', 'c|d', 'e']);
    assert.deepEqual(tokenize(`grep ''`), ['grep', '']);
    assert.equal(tokenize(`grep "x`), null);
    assert.equal(run(`grep "x`).error, 'unclosed quote');
  });
  it('ls, cat, head, tail and wc', () => {
    assert.deepEqual(run('ls').out, ['exhibit_a.txt', 'exhibit_b.txt']);
    assert.deepEqual(run('cat exhibit_b.txt').out, FILES[1].lines);
    assert.deepEqual(run('head -n 2 exhibit_a.txt').out, FILES[0].lines.slice(0, 2));
    assert.deepEqual(run('tail -1 exhibit_a.txt').out, [FILES[0].lines[4]]);
    assert.deepEqual(run('cat exhibit_a.txt | wc -l').out, ['5']);
    assert.match(run('cat nope.txt').error ?? '', /no such file/);
  });
  it('grep matches fixed text (not a regex), with -i, -v and -c', () => {
    assert.deepEqual(run(`grep '10.0.0.5' exhibit_a.txt`).out.length, 3);
    assert.deepEqual(run(`grep -c ' 200' exhibit_a.txt`).out, ['3']);
    assert.deepEqual(run(`grep -v 200 exhibit_a.txt | wc -l`).out, ['2']);
    assert.deepEqual(run(`grep -i 'post' exhibit_a.txt`).out, ['10.0.0.7 POST /login 302']);
    assert.deepEqual(run(`grep '.*' exhibit_a.txt`).out, [], 'regex metacharacters are literal');
    assert.deepEqual(run(`grep '(a+)+$' exhibit_a.txt`).out, []);
  });
  it('sort, uniq -c, cut and awk build a count per field', () => {
    assert.deepEqual(run(`awk '{print $1}' exhibit_a.txt | sort | uniq -c | sort -rn | head -1`).out, ['      3 10.0.0.5']);
    assert.deepEqual(run(`cut -d , -f 1 exhibit_b.txt`).out, ['host', 'web1', 'db1']);
    assert.deepEqual(run(`cut -d, -f2 exhibit_b.txt | tail -n 2`).out, ['frontend', 'database']);
    assert.deepEqual(run(`awk '{print $3, $4}' exhibit_a.txt | head -1`).out, ['/a 200']);
    assert.match(run(`awk 'BEGIN{system("x")}' exhibit_a.txt`).error ?? '', /only/);
  });
  it('unknown commands, limits and empty input', () => {
    assert.match(run('rm -rf /').error ?? '', /command not found/);
    assert.deepEqual(run('   ').out, []);
    assert.match(run('x'.repeat(TERM_LIMITS.input + 1)).error ?? '', /limited/);
    assert.match(run(Array(TERM_LIMITS.stages + 1).fill('cat exhibit_a.txt').join(' | ')).error ?? '', /at most/);
    const big = runCommand('cat big', [{ name: 'big', lines: Array.from({ length: 1000 }, (_, i) => String(i)) }]);
    assert.equal(big.out.length, TERM_LIMITS.outLines + 1);
    assert.match(big.out.at(-1)!, /more lines/);
  });
  it('grep -n, options after TEXT and --, and clear errors for unsupported options', () => {
    assert.deepEqual(run(`grep -n POST exhibit_a.txt`).out, ['4:10.0.0.7 POST /login 302']);
    assert.deepEqual(run(`grep 200 -v exhibit_a.txt | wc -l`).out, ['2']);
    assert.deepEqual(runCommand('grep -- -x f', [{ name: 'f', lines: ['a -x', 'b'] }]).out, ['a -x']);
    assert.match(run(`grep -E 'a|b' exhibit_a.txt`).error ?? '', /plain text/);
    assert.match(run(`grep -w a exhibit_a.txt`).error ?? '', /unsupported option -w/);
    assert.match(run(`head -5x exhibit_a.txt`).error ?? '', /unsupported option/);
    assert.match(run(`sort -z exhibit_a.txt`).error ?? '', /unsupported option -z/);
  });
  it('sort -t/-k/-u, uniq -d, cut ranges and awk -F', () => {
    const f = [{ name: 'f', lines: ['a,1,x', 'b,3,y', 'a,2,z', 'a,2,z'] }];
    const r = (c: string) => runCommand(c, f).out;
    assert.deepEqual(r('sort -t, -k2 -n f'), ['a,1,x', 'a,2,z', 'a,2,z', 'b,3,y']);
    assert.deepEqual(r('sort -u f'), ['a,1,x', 'a,2,z', 'b,3,y']);
    assert.deepEqual(r('uniq -d f'), ['a,2,z']);
    assert.deepEqual(r('uniq -cd f'), ['      2 a,2,z']);
    assert.deepEqual(r('cut -d, -f1-2 f | head -1'), ['a,1']);
    assert.deepEqual(r(`awk -F, '{print $3}' f | sort -u`), ['x', 'y', 'z']);
  });
  it('names exhibit files predictably', () => assert.equal(fileName('C'), 'exhibit_c.txt'));
});

const T = (over: Partial<Task> = {}): Task => ({
  id: 'count', type: 'terminal', prompt: 'Use the terminal: how many requests returned 200?', exhibitRefs: ['A'], points: 1, topic: 'webapp', domain: 'Vulnerability Management',
  concept: 'idor', options: [], key: { text: '3' }, explanations: { answer: 'Three lines in Exhibit A end with status 200.' }, reason: 'Filtering Exhibit A for status 200 leaves three requests from the client.',
  takeaway: 'Count with grep and wc.', hints: ['Try grep with the status code.', 'Pipe the result into wc -l.'], evidenceRefs: [{ artifactId: 'A', lines: [1] }], answerHint: 'a number', ...over,
});

describe('terminal tasks', () => {
  it('score exact typed answers, ignoring case and spacing', () => {
    assert.equal(taskFraction(T(), { text: ' 3 ' }), 1);
    assert.equal(taskFraction(T({ key: { text: 'Web Shell' } }), { text: 'web   shell' }), 1);
    assert.equal(taskFraction(T(), { text: '4' }), 0);
    assert.equal(taskFraction(T(), undefined), 0);
    assert.equal(isAnswered(T(), { text: '  ' }), false);
    assert.equal(isAnswered(T(), { text: '3' }), true);
  });
  it('the guard compares typed keys after normalizing', () => {
    assert.ok(keysEqual('terminal', { text: '3' }, { text: '3 ' }));
    assert.ok(!keysEqual('terminal', { text: '3' }, { text: '4' }));
    assert.ok(!keysEqual('terminal', { text: '' }, { text: '' }));
    assert.equal(normalizeAnswer('  A  B '), 'a b');
  });
  it('validation requires a key, an exhibit, an answer hint and no options', () => {
    const ok = validateTask(T(), new Set(['A']), new Map([['A', 5]]));
    assert.deepEqual(ok, []);
    const bad = validateTask(T({ key: {}, options: [{ id: 'x', text: 'x' }], answerHint: undefined, explanations: {} }), new Set(['A']), new Map([['A', 5]]));
    assert.ok(bad.some((p) => /typed answer key/.test(p)) && bad.some((p) => /no options/.test(p)) && bad.some((p) => /answer hint/.test(p)) && bad.some((p) => /explanation missing/.test(p)));
  });
  it('typed answers survive a draft round trip and are length-capped', () => {
    const code = serialize({ templates: [{ id: 'web-idor', version: 1 }], seed: 7, level: 2 });
    const d = cleanDraft({ savedAt: 1, versions: {}, run: { runId: 'r', mode: 'practice', level: 2, phase: 'answering', index: 0, items: [{ code, topic: 'webapp' }], times: [], states: [{ code, mode: 'practice', attemptId: 'a', answers: { count: { text: 'x'.repeat(500) } } }] } });
    assert.ok(d, 'draft rejected');
    assert.equal(d!.run.states[0].answers.count.text?.length, 200);
  });
  it('renders the terminal and typed answer as text only', () => {
    const task: PublicTask = { id: 'count', type: 'terminal', prompt: 'How many <script>?', exhibitRefs: ['A'], points: 1, topic: 'webapp', domain: 'Vulnerability Management', concept: 'idor', options: [], hintCount: 2, answerHint: 'a number' };
    const exhibits: Artifact[] = [{ id: 'A', kind: 'log', title: 'Log', lines: ['<img src=x onerror=alert(1)>'] }];
    const html = renderToStaticMarkup(createElement(QuestionBody, { task, answer: { text: '<svg onload=alert(1)>' }, onAnswer: () => undefined, disabled: false, exhibits }));
    assert.ok(!/<img|<svg|<script/i.test(html), 'markup leaked');
    assert.ok(html.includes('exhibit_a.txt') && html.includes('Terminal command') && html.includes('a number'));
    const after = renderToStaticMarkup(createElement(QuestionBody, { task, answer: { text: '3' }, onAnswer: () => undefined, disabled: true, exhibits, feedback: { key: { text: '3' }, explanations: { answer: 'Three lines match.' } } }));
    assert.ok(after.includes('Correct') && !after.includes('Terminal command'), 'no terminal after submit');
  });
});
