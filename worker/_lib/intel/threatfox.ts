/** ThreatFox (abuse.ch): IOCs for an IP, domain, URL or hash. Fixed host; needs ABUSECH_AUTH_KEY. */
import { upstream } from '../errors';
import { postJson } from '../providers';
import type { Env } from '../env';
import type { PivotRoot, ThreatfoxIoc } from '../../../shared/graph/normalize/pivot';

interface ThreatfoxResponse { query_status?: string; data?: unknown }

const MAX_IOCS = 50;

/** Matching IOCs; an empty array when ThreatFox has no record. Anything but `ok` or `no_result` is an error. */
export async function threatfoxIocs(env: Env, entity: PivotRoot): Promise<ThreatfoxIoc[]> {
  // ThreatFox stores IP indicators as "ip:port", so an IP needs a substring search that is narrowed again below.
  const exact = entity.type !== 'ip';
  const r = await postJson<ThreatfoxResponse>(
    'https://threatfox-api.abuse.ch/api/v1/',
    { query: 'search_ioc', search_term: entity.value, exact_match: exact },
    { 'Auth-Key': env.ABUSECH_AUTH_KEY ?? '' },
  );
  if (r.query_status === 'no_result') return [];
  if (r.query_status !== 'ok') throw upstream(`ThreatFox answered "${String(r.query_status ?? 'nothing').slice(0, 40)}".`);
  const rows = (Array.isArray(r.data) ? r.data : []).filter((x): x is ThreatfoxIoc => typeof x === 'object' && x !== null);
  const mine = exact ? rows : rows.filter((x) => x.ioc === entity.value || (typeof x.ioc === 'string' && x.ioc.startsWith(`${entity.value}:`)));
  return mine.slice(0, MAX_IOCS);
}
