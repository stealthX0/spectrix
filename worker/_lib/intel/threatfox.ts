/** ThreatFox (abuse.ch): IOCs for an IP, domain, URL or hash. Fixed host; needs ABUSECH_AUTH_KEY. */
import { upstream } from '../errors';
import { postJson } from '../providers';
import type { Env } from '../env';
import type { PivotRoot, ThreatfoxIoc } from '../../../shared/graph/normalize/pivot';

interface ThreatfoxResponse { query_status?: string; data?: unknown }

const MAX_IOCS = 50;

/** Matching IOCs; an empty array when ThreatFox has no record. Anything but `ok` or `no_result` is an error. */
export async function threatfoxIocs(env: Env, entity: PivotRoot): Promise<ThreatfoxIoc[]> {
  const r = await postJson<ThreatfoxResponse>(
    'https://threatfox-api.abuse.ch/api/v1/',
    // ThreatFox stores an IP as "ip:port", and an exact search for the bare address answers no_result (checked live
    // 2026-11-21), so an IP is searched without exact_match and the rows are filtered to that address below.
    { query: 'search_ioc', search_term: entity.value, exact_match: entity.type !== 'ip' },
    { 'Auth-Key': env.ABUSECH_AUTH_KEY ?? '' },
  );
  if (r.query_status === 'no_result') return [];
  if (r.query_status !== 'ok') throw upstream(`ThreatFox answered "${String(r.query_status ?? 'nothing').slice(0, 40)}".`);
  const rows = (Array.isArray(r.data) ? r.data : []).filter((x): x is ThreatfoxIoc => typeof x === 'object' && x !== null);
  // The non-exact search for an IP also matches longer addresses (1.2.3.4 finds 1.2.3.45:80): keep only this address.
  const mine = entity.type !== 'ip' ? rows : rows.filter((x) => typeof x.ioc === 'string' && (x.ioc === entity.value || x.ioc.startsWith(`${entity.value}:`) || x.ioc.startsWith(`[${entity.value}]:`)));
  return mine.slice(0, MAX_IOCS);
}
