import { ok, route } from '../../_lib/respond';
import { ApiError, badInput } from '../../_lib/errors';
import { param, readBytesLimited } from '../../_lib/input';
import { fetchJson } from '../../_lib/safeFetch';
import { budgetClientOf, takeProviderBudget } from '../../_lib/ratelimit';
import { MAX_UPLOAD_BYTES, cleanFileName } from './upload';
import type { Env } from '../../_lib/env';
import type { BazaarUploadResult } from '../../../shared/types';

interface MbUpload { query_status?: string }

const toHex = (buf: ArrayBuffer) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');

/**
 * POST /api/file/bazaar?name=<filename>      body: raw file bytes (max 32 MB)
 * Uploads the file to MalwareBazaar (abuse.ch), anonymously. MalwareBazaar publishes every upload as a malware sample
 * that anyone can download. Nothing is stored by this Worker.
 */
export const onRequestPost = route(async (ctx) => {
  const url = new URL(ctx.request.url);
  const env = ctx.env as Env;
  if (!env.ABUSECH_AUTH_KEY) throw new ApiError(503, 'NOT_CONFIGURED', 'MalwareBazaar upload is not enabled on this site (no ABUSECH_AUTH_KEY configured).');
  const bytes = await readBytesLimited(ctx.request, MAX_UPLOAD_BYTES);
  if (bytes.byteLength === 0) throw badInput('The file is empty.');
  const name = cleanFileName(param(url, 'name', 300));

  const budget = await takeProviderBudget(env, 'mbupload', Date.now(), 1, { clientId: budgetClientOf(ctx.request) });
  if (!budget.ok) throw new ApiError(429, 'PROVIDER_BUDGET', `MalwareBazaar upload quota reached: ${budget.why}.`, { 'retry-after': String(budget.retryAfter ?? 60) });

  const sha256 = toHex(await crypto.subtle.digest('SHA-256', bytes as unknown as BufferSource));
  const form = new FormData();
  form.append('json_data', JSON.stringify({ anonymous: 1 }));
  form.append('file', new Blob([bytes as unknown as ArrayBuffer], { type: 'application/octet-stream' }), name);
  const r = await fetchJson<MbUpload>('https://mb-api.abuse.ch/api/v1/', {
    method: 'POST', body: form, timeoutMs: 25_000, headers: { 'Auth-Key': env.ABUSECH_AUTH_KEY },
  });
  const qs = r.query_status ?? '';
  if (qs !== 'inserted' && qs !== 'file_already_known') throw new ApiError(502, 'UPSTREAM_ERROR', `MalwareBazaar refused the upload: ${qs.replace(/[^a-z_]/gi, '').slice(0, 60) || 'no status'}.`);
  const out: BazaarUploadResult = { status: qs === 'inserted' ? 'inserted' : 'known', sha256, link: `https://bazaar.abuse.ch/sample/${sha256}/` };
  return ok(out);
});
