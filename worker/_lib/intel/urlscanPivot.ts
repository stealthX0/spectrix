/** urlscan.io pivot: past scans of a domain or IP. Search API only (one request); the result endpoint is never called. */
import { fetchJson } from '../safeFetch';
import type { Env } from '../env';
import type { PivotRoot, UrlscanHit } from '../../../shared/graph/normalize/pivot';

interface UrlscanSearch { results?: UrlscanHit[] | null }

const SIZE = 50;

export async function urlscanHits(env: Env, entity: PivotRoot): Promise<UrlscanHit[]> {
  const q = `${entity.type === 'ip' ? 'page.ip' : 'page.domain'}:"${entity.value}"`;
  const r = await fetchJson<UrlscanSearch>(`https://urlscan.io/api/v1/search/?q=${encodeURIComponent(q)}&size=${SIZE}`, { headers: { 'API-Key': env.URLSCAN_API_KEY ?? '' } });
  return Array.isArray(r.results) ? r.results.slice(0, SIZE) : [];
}
