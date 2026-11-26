/**
 * URL Intelligence and File Analysis show their report only when every stage has ended, the rendered-page capture and
 * the content analysis included (Phishing Investigation already waits for all its stages, see ResultsShell).
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { captureEnded } from '../src/components/sandbox/captureTrigger';
import { fileReportReady, fileStages, type FileProgress } from '../src/pages/file/fileProgress';
import { emptyState } from '../src/lib/fileContentPipeline';
import type { ContentReport } from '../shared/fileContent/types';

const report = { urls: [{ url: 'https://a.example/' }], embedded: [], findings: [], complete: true } as unknown as ContentReport;
const done: FileProgress = { content: { status: 'done', report }, wording: { status: 'idle' }, pipe: emptyState(), rep: 'success' };
const busyPipe = (capture: 'queued' | 'running' | 'idle') => ({
  ...emptyState(), busy: true,
  urls: [{ record: { url: 'https://a.example/' }, lookup: { status: 'done', result: {} }, capture: { status: capture } }],
}) as unknown as FileProgress['pipe'];

describe('File Analysis waits for every stage', () => {
  it('is ready only when content analysis, translation, link lookups, captures and the hash reputation have all ended', () => {
    assert.equal(fileReportReady(done), true);
    assert.equal(fileReportReady({ ...done, content: { status: 'running', files: 1, entry: 'x' } }), false, 'content analysis running');
    assert.equal(fileReportReady({ ...done, content: { status: 'idle' } }), false, 'content analysis not started');
    assert.equal(fileReportReady({ ...done, wording: { status: 'running', language: 'Spanish' } }), false, 'translation running');
    assert.equal(fileReportReady({ ...done, pipe: busyPipe('running') }), false, 'a rendered-page capture is running');
    assert.equal(fileReportReady({ ...done, rep: 'loading' }), false, 'hash reputation running');
    assert.equal(fileReportReady({ ...done, rep: 'idle' }), false, 'hash reputation not started');
  });
  it('an analysis that ended without a report (stopped, failed, could not start) does not hold the report back', () => {
    for (const content of [{ status: 'stopped', reason: 'timeout' }, { status: 'failed', message: 'x' }, { status: 'unavailable', message: 'x' }] as FileProgress['content'][]) {
      assert.equal(fileReportReady({ ...done, content }), true, content.status);
    }
  });
  it('the progress lists each stage, with the capture still running', () => {
    const st = fileStages({ ...done, pipe: busyPipe('running'), rep: 'loading' });
    assert.deepEqual(st.map((s) => s.id), ['static', 'content', 'lookups', 'captures', 'hashes', 'rep']);
    assert.equal(st.find((s) => s.id === 'captures')!.state, 'running');
    assert.match(st.find((s) => s.id === 'captures')!.note!, /0 of 1 finished/);
    assert.equal(st.find((s) => s.id === 'rep')!.state, 'running');
    const early = fileStages({ ...done, content: { status: 'running', files: 2, entry: 'word/document.xml' } });
    assert.equal(early.find((s) => s.id === 'captures')!.state, 'waiting');
    assert.match(early.find((s) => s.id === 'content')!.note!, /2 parts read, now word\/document\.xml/);
  });
  it('FilePage shows the progress, not the report, until then', () => {
    const src = readFileSync('src/pages/FilePage.tsx', 'utf8');
    assert.match(src, /fileReportReady\(progress\)/);
    assert.match(src, /\{view && showFileReport && <div className="mb-4"><LocalReport/);
    assert.match(src, /\{local && showFileReport && \(/);
    assert.match(src, /\{\(!local \|\| showFileReport\) && <Result state=\{rep\}/);
  });
});

describe('URL Intelligence waits for the rendered page', () => {
  it('the capture has ended on a result or an error, or when it never starts (out-of-scope target)', () => {
    assert.equal(captureEnded(null, null), false, 'not started yet');
    assert.equal(captureEnded(null, { status: 'loading' }), false, 'rendering');
    assert.equal(captureEnded(null, { status: 'idle' }), false);
    assert.equal(captureEnded(null, { status: 'done' }), true);
    assert.equal(captureEnded(null, { status: 'error' }), true);
    assert.equal(captureEnded('internal address', null), true);
  });
  it('UrlPage keeps the whole report hidden until AutoCapture has settled, and the headline verdict includes the page', () => {
    const src = readFileSync('src/pages/UrlPage.tsx', 'utf8');
    assert.match(src, /<div className="space-y-4" hidden=\{!isReady\}>/);
    assert.match(src, /onSettled=\{\(lookup, capture\) => setSettled\(\{ lookup, capture \}\)\}/);
    assert.match(src, /combinedAssessment\(d, page\.signals, page\.capture\)/);
  });
});

describe('Phishing Investigation waits for every stage', () => {
  it('the dashboard mounts only when sender, links, attachments (content analysis included) and the rendered pages have settled', () => {
    const shell = readFileSync('src/pages/phishing/ResultsShell.tsx', 'utf8');
    assert.match(shell, /const ready = sender\.settled && links\.settled && att\.settled && render\.settled;/);
    assert.match(shell, /return ready\s*\? <FinishedReport/);
    const render = readFileSync('src/pages/phishing/renderStage.ts', 'utf8');
    assert.match(render, /\.finally\(\(\) => \{ if \(!ac\.signal\.aborted\) setSettled\(true\); \}\)/, 'renders settle only after every capture ended');
    const att = readFileSync('src/pages/phishing/AttachmentPanel.tsx', 'utf8');
    assert.match(att, /await contentTask;\s*if \(live\) setSettled\(true\);/, 'attachments settle only after the content analysis (and its translation)');
  });
});
