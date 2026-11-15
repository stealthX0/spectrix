/** VirusTotal relationships of a domain or IP: one relationship per request. Fixed host; needs VIRUSTOTAL_API_KEY. */
import { ApiError, upstream } from '../errors';
import { USER_AGENT } from '../safeFetch';
import type { Env } from '../env';
import type { PivotRoot } from '../../../shared/graph/normalize/pivot';

export type VtRelationship = 'resolutions' | 'communicating_files';

const NAME: Record<VtRelationship, string> = { resolutions: 'passive DNS resolutions', communicating_files: 'communicating files' };
/** The most objects VirusTotal returns for a relationship in one page. */
const PAGE = 40;

/**
 * The objects of one relationship; an empty array when VirusTotal does not know the domain or IP.
 * A 403 means the key may not read this relationship (some are reserved for premium keys), which is an error to show.
 */
export async function vtRelation<T>(env: Env, entity: PivotRoot, relationship: VtRelationship): Promise<T[]> {
  const collection = entity.type === 'ip' ? 'ip_addresses' : 'domains';
  const url = `https://www.virustotal.com/api/v3/${collection}/${encodeURIComponent(entity.value)}/${relationship}?limit=${PAGE}`;
  let res: Response;
  try {
    res = await fetch(url, { headers: { accept: 'application/json', 'user-agent': USER_AGENT, 'x-apikey': env.VIRUSTOTAL_API_KEY ?? '' }, signal: AbortSignal.timeout(6000) });
  } catch (e) {
    const timeout = e instanceof Error && (e.name === 'TimeoutError' || e.name === 'AbortError');
    throw new ApiError(timeout ? 504 : 502, timeout ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_ERROR', timeout ? 'VirusTotal timed out.' : 'VirusTotal is unreachable.');
  }
  if (res.status === 404) return [];
  if (res.status === 403) throw upstream(`VirusTotal ${NAME[relationship]} are not available on the public API with this key.`);
  if (res.status === 429) throw upstream('VirusTotal rate limit reached; try again later.');
  if (!res.ok) throw upstream(`VirusTotal returned HTTP ${res.status}.`);
  let body: { data?: unknown };
  try {
    body = (await res.json()) as { data?: unknown };
  } catch {
    throw upstream('VirusTotal returned a malformed response.');
  }
  return (Array.isArray(body?.data) ? body.data : []).filter((x): x is T => typeof x === 'object' && x !== null).slice(0, PAGE);
}
