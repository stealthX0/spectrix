import { ok, route } from '../../../_lib/respond';
import { ApiError, badInput } from '../../../_lib/errors';
import { param, readBytesLimited } from '../../../_lib/input';
import { fetchJson } from '../../../_lib/safeFetch';
import { budgetClientOf, takeProviderBudget } from '../../../_lib/ratelimit';
import { MAX_UPLOAD_BYTES, cleanFileName } from '../upload';
import type { Env } from '../../../_lib/env';
import type { HybridSubmitResult } from '../../../../shared/types';

/** Hybrid Analysis sandbox environment: Windows 10 64-bit. */
export const HYBRID_ENVIRONMENT_ID = 160;

interface HaSubmit { job_id?: string; sha256?: string; environment_id?: number }

/**
 * POST /api/file/hybrid/submit?name=<filename>      body: raw file bytes (max 32 MB)
 * Submits the file to the Hybrid Analysis sandbox (detonation takes several minutes). Submissions on a free key are
 * public. Poll the returned job id with /api/file/hybrid/report. Nothing is stored by this Worker.
 */
export const onRequestPost = route(async (ctx) => {
  const url = new URL(ctx.request.url);
  const env = ctx.env as Env;
  if (!env.HYBRID_ANALYSIS_API_KEY) throw new ApiError(503, 'NOT_CONFIGURED', 'Sandbox submission is not enabled on this site (no HYBRID_ANALYSIS_API_KEY configured).');
  const bytes = await readBytesLimited(ctx.request, MAX_UPLOAD_BYTES);
  if (bytes.byteLength === 0) throw badInput('The file is empty.');
  const name = cleanFileName(param(url, 'name', 300));

  const budget = await takeProviderBudget(env, 'hybridanalysis', Date.now(), 1, { clientId: budgetClientOf(ctx.request) });
  if (!budget.ok) throw new ApiError(429, 'PROVIDER_BUDGET', `Hybrid Analysis quota reached: ${budget.why}.`, { 'retry-after': String(budget.retryAfter ?? 60) });

  const form = new FormData();
  form.append('file', new Blob([bytes as unknown as ArrayBuffer], { type: 'application/octet-stream' }), name);
  form.append('environment_id', String(HYBRID_ENVIRONMENT_ID));
  const r = await fetchJson<HaSubmit>('https://www.hybrid-analysis.com/api/v2/submit/file', {
    method: 'POST', body: form, timeoutMs: 25_000, headers: { 'api-key': env.HYBRID_ANALYSIS_API_KEY, 'user-agent': 'Falcon Sandbox' },
  });
  if (!r.job_id || !/^[A-Za-z0-9]{8,64}$/.test(r.job_id)) throw new ApiError(502, 'UPSTREAM_ERROR', 'Hybrid Analysis did not return a job id.');
  const sha256 = typeof r.sha256 === 'string' && /^[a-f0-9]{64}$/i.test(r.sha256) ? r.sha256.toLowerCase() : null;
  const out: HybridSubmitResult = { jobId: r.job_id, sha256, link: sha256 ? `https://www.hybrid-analysis.com/sample/${sha256}` : null };
  return ok(out);
});
