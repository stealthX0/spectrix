import { ok, route } from '../../../_lib/respond';
import { ApiError, badInput } from '../../../_lib/errors';
import { param } from '../../../_lib/input';
import { fetchJson } from '../../../_lib/safeFetch';
import { budgetClientOf, takeProviderBudget } from '../../../_lib/ratelimit';
import type { Env } from '../../../_lib/env';
import type { HybridReport } from '../../../../shared/types';

interface HaState { state?: string; error?: string | null }
interface HaSummary {
  verdict?: string | null; threat_score?: number | null; threat_level?: number | null; av_detect?: number | null; vx_family?: string | null;
  sha256?: string | null; environment_description?: string | null;
}

/**
 * GET /api/file/hybrid/report?id=<job id from /api/file/hybrid/submit>
 * The state of a Hybrid Analysis sandbox run, and its verdict once finished. Each poll costs one request (two when the
 * run has finished) from the Hybrid Analysis quota, so the UI backs off.
 */
export const onRequestGet = route(async (ctx) => {
  const url = new URL(ctx.request.url);
  const env = ctx.env as Env;
  const id = param(url, 'id', 100);
  if (!/^[A-Za-z0-9]{8,64}$/.test(id)) throw badInput('Missing or malformed job id.');
  if (!env.HYBRID_ANALYSIS_API_KEY) throw new ApiError(503, 'NOT_CONFIGURED', 'Sandbox submission is not enabled on this site (no HYBRID_ANALYSIS_API_KEY configured).');
  const headers = { 'api-key': env.HYBRID_ANALYSIS_API_KEY, 'user-agent': 'Falcon Sandbox' };
  const take = async () => {
    const b = await takeProviderBudget(env, 'hybridanalysis', Date.now(), 1, { clientId: budgetClientOf(ctx.request) });
    if (!b.ok) throw new ApiError(429, 'PROVIDER_BUDGET', `Hybrid Analysis quota reached: ${b.why}.`, { 'retry-after': String(b.retryAfter ?? 60) });
  };

  await take();
  const s = await fetchJson<HaState>(`https://www.hybrid-analysis.com/api/v2/report/${id}/state`, { headers });
  const raw = (s.state ?? '').toUpperCase();
  const state: HybridReport['state'] = raw === 'SUCCESS' ? 'completed' : raw === 'ERROR' ? 'error' : raw === 'IN_PROGRESS' ? 'in-progress' : 'queued';
  const out: HybridReport = { id, state, error: state === 'error' ? (s.error ?? 'The sandbox run failed.').slice(0, 300) : null, verdict: null, threatScore: null, avDetect: null, family: null, environment: null, link: null };
  if (state === 'completed') {
    await take();
    const r = await fetchJson<HaSummary>(`https://www.hybrid-analysis.com/api/v2/report/${id}/summary`, { headers });
    const sha256 = typeof r.sha256 === 'string' && /^[a-f0-9]{64}$/i.test(r.sha256) ? r.sha256.toLowerCase() : null;
    Object.assign(out, {
      verdict: r.verdict ?? null, threatScore: r.threat_score ?? null, avDetect: r.av_detect ?? null, family: r.vx_family ?? null,
      environment: r.environment_description ?? null, link: sha256 ? `https://www.hybrid-analysis.com/sample/${sha256}` : null,
    });
  }
  return ok(out);
});
