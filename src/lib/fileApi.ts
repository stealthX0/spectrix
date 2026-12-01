import { ApiClientError, retryAfterOf } from './api';
import { sessionFetch } from './session';
import type { ApiResponse, BazaarUploadResult, FileUploadResult, HybridSubmitResult } from '../../shared/types';

/** Largest file the site will forward to VirusTotal (its direct-upload limit is just under 32 MB). */
export const MAX_UPLOAD_BYTES = 32_000_000;
/** Largest file analysed in the browser (everything is held in memory). */
// One definition, shared with content analysis (shared/fileContent/limits.ts).
export { MAX_LOCAL_BYTES } from '../../shared/fileContent/limits';

export const fmtBytes = (n: number) => (n < 1024 ? `${n} B` : n < 1024 ** 2 ? `${(n / 1024).toFixed(1)} KB` : n < 1024 ** 3 ? `${(n / 1024 ** 2).toFixed(1)} MB` : `${(n / 1024 ** 3).toFixed(2)} GB`);

/** POSTs the raw file to one of the Worker's file-forwarding endpoints and returns its data. */
async function postFile<T>(path: string, file: File, signal?: AbortSignal): Promise<T> {
  const url = `${path}${path.includes('?') ? '&' : '?'}name=${encodeURIComponent(file.name)}`;
  let res: Response;
  try {
    res = await sessionFetch(url, { method: 'POST', body: file, headers: { 'content-type': 'application/octet-stream' }, signal });
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') throw e;
    throw new ApiClientError('Could not reach the API. Check your connection.', 'NETWORK', 0);
  }
  let body: ApiResponse<T> | null = null;
  try { body = (await res.json()) as ApiResponse<T>; } catch { /* handled below */ }
  if (!body || typeof body !== 'object' || !('ok' in body)) throw new ApiClientError(`Unexpected response from the API (HTTP ${res.status}).`, 'BAD_RESPONSE', res.status);
  if (!body.ok) throw new ApiClientError(body.error.message, body.error.code, res.status, retryAfterOf(res));
  return body.data;
}

/** Sends the raw file to VirusTotal through /api/file/upload. */
export const uploadFile = (file: File, signal?: AbortSignal) => postFile<FileUploadResult>('/api/file/upload?confirm=1', file, signal);
/** Sends the raw file to the Hybrid Analysis sandbox through /api/file/hybrid/submit. */
export const submitHybrid = (file: File, signal?: AbortSignal) => postFile<HybridSubmitResult>('/api/file/hybrid/submit', file, signal);
/** Sends the raw file to MalwareBazaar through /api/file/bazaar. */
export const uploadBazaar = (file: File, signal?: AbortSignal) => postFile<BazaarUploadResult>('/api/file/bazaar', file, signal);
