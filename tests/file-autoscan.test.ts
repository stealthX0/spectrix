import { afterEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { ctxFor, jsonRes, mockFetch } from './helpers';
import { onRequestPost as hybridSubmit, HYBRID_ENVIRONMENT_ID } from '../worker/api/file/hybrid/submit';
import { onRequestGet as hybridReport } from '../worker/api/file/hybrid/report';
import { MAX_UPLOAD_BYTES } from '../worker/api/file/upload';
import { resolve } from '../worker/routes';
import { costFor, resetRateLimitMemory } from '../worker/_lib/ratelimit';
import { vtPlan } from '../src/pages/file/scanPlan';
import type { FileReputation } from '../shared/types';

type Fn = (c: never) => Response | Promise<Response>;
const run = async (fn: unknown, ctx: unknown) => { const res = await (fn as Fn)(ctx as never); return { status: res.status, body: (await res.json()) as any }; };
const raw = (path: string, data: BodyInit | null, env: Record<string, unknown>) => ctxFor(path, { method: 'POST', body: data, env });
let mf: ReturnType<typeof mockFetch> | undefined;
afterEach(() => { mf?.restore(); resetRateLimitMemory(); });

const SHA = 'a'.repeat(64);
const bytes = () => new Uint8Array([1, 2, 3, 4, 5]);

describe('/api/file/hybrid/submit and /report', () => {
  const env = { HYBRID_ANALYSIS_API_KEY: 'k-ha' };
  it('needs a key, a non-empty file and respects the 32 MB cap, without calling out', async () => {
    mf = mockFetch([]);
    assert.equal((await run(hybridSubmit, raw('/api/file/hybrid/submit?name=a.bin', bytes(), {}))).status, 503);
    assert.equal((await run(hybridSubmit, raw('/api/file/hybrid/submit?name=a.bin', new Uint8Array(0), env))).status, 400);
    assert.equal((await run(hybridSubmit, raw('/api/file/hybrid/submit?name=a.bin', new Uint8Array(MAX_UPLOAD_BYTES + 1), env))).status, 413);
    assert.equal(mf.calls.length, 0);
  });
  it('submits the file as multipart with the environment and returns the job id', async () => {
    let form: FormData | undefined;
    let key = '';
    mf = mockFetch([(u, init) => {
      if (u.hostname !== 'www.hybrid-analysis.com') return undefined;
      assert.equal(u.pathname, '/api/v2/submit/file');
      form = init?.body as FormData;
      key = (init?.headers as Record<string, string>)['api-key'];
      return jsonRes({ job_id: '5f1d2c3b4a5e6f7a8b9c0d1e', sha256: SHA.toUpperCase(), environment_id: HYBRID_ENVIRONMENT_ID });
    }]);
    const r = await run(hybridSubmit, raw('/api/file/hybrid/submit?name=C%3A%5Cx%5Cinvoice.exe', bytes(), env));
    assert.equal(r.status, 200);
    assert.deepEqual(r.body.data, { jobId: '5f1d2c3b4a5e6f7a8b9c0d1e', sha256: SHA, link: `https://www.hybrid-analysis.com/sample/${SHA}` });
    assert.equal(key, 'k-ha');
    assert.equal(form!.get('environment_id'), String(HYBRID_ENVIRONMENT_ID));
    assert.equal((form!.get('file') as File).name, 'invoice.exe');
  });
  it('reports a running job without a verdict, using only the state call', async () => {
    mf = mockFetch([(u) => (u.hostname === 'www.hybrid-analysis.com' ? jsonRes({ state: 'IN_PROGRESS' }) : undefined)]);
    const r = await run(hybridReport, ctxFor('/api/file/hybrid/report?id=5f1d2c3b4a5e6f7a8b9c0d1e', { env }));
    assert.equal(r.body.data.state, 'in-progress');
    assert.equal(r.body.data.verdict, null);
    assert.equal(mf.calls.length, 1);
  });
  it('fetches the summary once the run has finished', async () => {
    mf = mockFetch([(u) => {
      if (u.hostname !== 'www.hybrid-analysis.com') return undefined;
      if (u.pathname.endsWith('/state')) return jsonRes({ state: 'SUCCESS' });
      return jsonRes({ verdict: 'malicious', threat_score: 100, av_detect: 64, vx_family: 'AgentTesla', sha256: SHA, environment_description: 'Windows 10 64 bit' });
    }]);
    const d = (await run(hybridReport, ctxFor('/api/file/hybrid/report?id=5f1d2c3b4a5e6f7a8b9c0d1e', { env }))).body.data;
    assert.equal(d.state, 'completed');
    assert.equal(d.verdict, 'malicious');
    assert.equal(d.threatScore, 100);
    assert.equal(d.avDetect, 64);
    assert.equal(d.family, 'AgentTesla');
    assert.equal(d.link, `https://www.hybrid-analysis.com/sample/${SHA}`);
  });
  it('rejects a malformed job id', async () => {
    mf = mockFetch([]);
    assert.equal((await run(hybridReport, ctxFor('/api/file/hybrid/report?id=../x', { env }))).status, 400);
    assert.equal(mf.calls.length, 0);
  });
});

describe('VirusTotal plan for a dropped file', () => {
  const rep = (vt: Partial<NonNullable<FileReputation['virustotal']>> | null, providers: FileReputation['providers'] = []): FileReputation =>
    ({ hash: SHA, algo: 'sha256', sha256: SHA, virustotal: vt === null ? null : ({ observed: true, lastAnalysis: null, ...vt } as NonNullable<FileReputation['virustotal']>), providers } as unknown as FileReputation);
  const file = { size: 10 };
  it('uploads a file VirusTotal has never seen (a new hash)', () => {
    assert.deepEqual(vtPlan(rep({ observed: false }), file, MAX_UPLOAD_BYTES), { kind: 'upload' });
  });
  it('never uploads or re-scans a hash VirusTotal already has, however old its last analysis', () => {
    const old = '2020-01-01T00:00:00.000Z';
    assert.deepEqual(vtPlan(rep({ lastAnalysis: old }), file, MAX_UPLOAD_BYTES), { kind: 'known', lastAnalysis: old });
    assert.deepEqual(vtPlan(rep({ lastAnalysis: null }), file, MAX_UPLOAD_BYTES), { kind: 'known', lastAnalysis: null });
    assert.equal(vtPlan(rep({}), null, MAX_UPLOAD_BYTES).kind, 'known');
  });
  it('shows why when it cannot scan: no file, too big, VirusTotal skipped', () => {
    assert.equal(vtPlan(rep({ observed: false }), null, MAX_UPLOAD_BYTES).kind, 'no-file');
    assert.equal(vtPlan(rep({ observed: false }), { size: MAX_UPLOAD_BYTES + 1 }, MAX_UPLOAD_BYTES).kind, 'too-big');
    const skipped = vtPlan(rep(null, [{ name: 'VirusTotal (multi-engine verdicts)', ok: false, ms: 0, skipped: true, error: 'No VIRUSTOTAL_API_KEY configured' }]), file, MAX_UPLOAD_BYTES);
    assert.deepEqual(skipped, { kind: 'unavailable', why: 'No VIRUSTOTAL_API_KEY configured' });
  });
});

describe('wiring', () => {
  it('the sandbox endpoints are routed with the right methods; there is no MalwareBazaar upload or VirusTotal re-scan', () => {
    assert.equal(resolve('POST', '/api/file/reanalyse').known, false);
    assert.ok(resolve('POST', '/api/file/hybrid/submit').handler);
    assert.ok(resolve('GET', '/api/file/hybrid/report').handler);
    assert.equal(resolve('POST', '/api/file/bazaar').known, false, 'files are never uploaded to MalwareBazaar');
    assert.equal(costFor('/api/file/hybrid/submit'), 15);
  });
  it('the File page uploads without a consent checkbox and says where the file goes', () => {
    const src = readFileSync('src/pages/FilePage.tsx', 'utf8');
    assert.ok(!/type="checkbox"/.test(src));
    assert.ok(src.includes('<VtScan file={scanFile} rep={d} />'));
    assert.ok(src.includes('<HybridScan file={scanFile} />'));
    assert.ok(!/uploadBazaar|api\/file\/bazaar|api\/file\/reanalyse/.test(src));
    assert.ok(!src.includes('file stays on your device'));
  });
});
