/** URLhaus (abuse.ch) pivots: payload → URLs, host → URLs, URL → payloads. Fixed host; needs ABUSECH_AUTH_KEY. */
import { upstream } from '../errors';
import { postForm } from '../providers';
import type { Env } from '../env';
import { normalizeHash } from '../../../shared/fileHash';
import type { PivotRoot, UrlhausAnswer } from '../../../shared/graph/normalize/pivot';

const BASE = 'https://urlhaus-api.abuse.ch/v1';

/** URLhaus indexes payloads by MD5 and SHA-256 only. */
export function urlhausUnsupported(entity: PivotRoot): string | null {
  return entity.type === 'hash' && normalizeHash(entity.value)?.algo === 'sha1' ? 'URLhaus looks up MD5 and SHA-256 hashes only' : null;
}

/** One request. `no_results` comes back as an empty answer; anything but that or `ok` is an error. */
export async function urlhausPivot(env: Env, entity: PivotRoot): Promise<UrlhausAnswer> {
  const headers = { 'Auth-Key': env.ABUSECH_AUTH_KEY ?? '' };
  let r: UrlhausAnswer;
  if (entity.type === 'hash') {
    const field = normalizeHash(entity.value)?.algo === 'md5' ? 'md5_hash' : 'sha256_hash';
    r = await postForm<UrlhausAnswer>(`${BASE}/payload/`, { [field]: entity.value }, headers);
  } else if (entity.type === 'url') {
    r = await postForm<UrlhausAnswer>(`${BASE}/url/`, { url: entity.value }, headers);
  } else {
    r = await postForm<UrlhausAnswer>(`${BASE}/host/`, { host: entity.value }, headers);
  }
  if (r.query_status === 'no_results') return {};
  if (r.query_status !== 'ok') throw upstream(`URLhaus answered "${String(r.query_status ?? 'nothing').slice(0, 40)}".`);
  return r;
}
