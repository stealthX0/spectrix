import { ok, route } from '../../_lib/respond';
import { ApiError, badInput } from '../../_lib/errors';
import { bodyParams, param } from '../../_lib/input';
import { fetchJson } from '../../_lib/safeFetch';
import { budgetClientOf, takeProviderBudget } from '../../_lib/ratelimit';
import { normalizeHash } from '../../../shared/fileHash';
import type { Env } from '../../_lib/env';
import type { FileReanalyseResult } from '../../../shared/types';

interface VtAnalyse { data?: { id?: string } }

/**
 * POST /api/file/reanalyse, JSON body fields: hash=<md5|sha1|sha256>
 * Asks VirusTotal to scan a file it already holds again (no bytes are sent). The File page calls this when VirusTotal's
 * last analysis is over a month old. Poll the returned analysis id with /api/file/analysis.
 */
export const onRequestPost = route(async (ctx) => {
  const url = await bodyParams(ctx.request);
  const env = ctx.env as Env;
  const h = normalizeHash(param(url, 'hash', 200));
  if (!h) throw badInput('Provide an MD5 (32), SHA-1 (40) or SHA-256 (64) hexadecimal hash.');
  if (!env.VIRUSTOTAL_API_KEY) throw new ApiError(503, 'NOT_CONFIGURED', 'File scanning is not enabled on this site (no VirusTotal key configured).');

  const budget = await takeProviderBudget(env, 'virustotal', Date.now(), 1, { clientId: budgetClientOf(ctx.request) });
  if (!budget.ok) throw new ApiError(429, 'PROVIDER_BUDGET', `VirusTotal quota reached: ${budget.why}.`, { 'retry-after': String(budget.retryAfter ?? 60) });

  let r: VtAnalyse;
  try {
    r = await fetchJson<VtAnalyse>(`https://www.virustotal.com/api/v3/files/${h.hash}/analyse`, { method: 'POST', headers: { 'x-apikey': env.VIRUSTOTAL_API_KEY } });
  } catch (e) {
    if (e instanceof ApiError && e.code === 'NOT_FOUND') throw new ApiError(404, 'NOT_FOUND', 'VirusTotal holds no copy of this file, so it cannot re-analyse it.');
    throw e;
  }
  const analysisId = r.data?.id;
  if (!analysisId) throw new ApiError(502, 'UPSTREAM_ERROR', 'VirusTotal did not return an analysis id.');
  const out: FileReanalyseResult = { analysisId, link: `https://www.virustotal.com/gui/file/${h.hash}` };
  return ok(out);
});
