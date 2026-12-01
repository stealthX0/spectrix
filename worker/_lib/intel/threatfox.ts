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

/** IOCs ThreatFox links to a file hash (MD5 or SHA-256 of a payload); an empty array when it has none. */
export async function threatfoxHash(env: Env, hash: string): Promise<ThreatfoxIoc[]> {
  const r = await postJson<ThreatfoxResponse>('https://threatfox-api.abuse.ch/api/v1/', { query: 'search_hash', hash }, { 'Auth-Key': env.ABUSECH_AUTH_KEY ?? '' });
  if (r.query_status === 'no_result') return [];
  if (r.query_status !== 'ok') throw upstream(`ThreatFox answered "${String(r.query_status ?? 'nothing').slice(0, 40)}".`);
  return (Array.isArray(r.data) ? r.data : []).filter((x): x is ThreatfoxIoc => typeof x === 'object' && x !== null).slice(0, MAX_IOCS);
}

/** ThreatFox IOCs at or above this confidence count as confirmation in a lookup (abuse.ch's own scale, 0 to 100). */
export const THREATFOX_CONFIRMED = 75;
/**
 * An IOC last active longer ago than this is history, not confirmation: C2 domains are dropped, re-registered and parked,
 * and IPs are reassigned (ThreatFox itself expires IOCs after about six months).
 */
export const THREATFOX_MAX_AGE_DAYS = 180;

/** ThreatFox timestamps look like "2026-11-21 10:00:00 UTC"; null when absent or unreadable. */
export function threatfoxTime(s: unknown): number | null {
  if (typeof s !== 'string' || !s.trim()) return null;
  const t = Date.parse(s.trim().replace(/ UTC$/i, 'Z').replace(' ', 'T'));
  return Number.isFinite(t) ? t : null;
}

/** A one-line summary of IOCs for a finding: families, threat types, the highest confidence and the newest activity. */
export function threatfoxSummary(iocs: ThreatfoxIoc[], now = Date.now()): { families: string[]; types: string[]; confidence: number | null; reference: string | null; lastSeen: string | null; ageDays: number | null } {
  const families = [...new Set(iocs.map((i) => (typeof i.malware_printable === 'string' ? i.malware_printable.trim() : '')).filter((f) => f && !/^unknown( malware)?$/i.test(f)))].slice(0, 5);
  const types = [...new Set(iocs.map((i) => (typeof i.threat_type_desc === 'string' ? i.threat_type_desc.trim() : '')).filter(Boolean))].slice(0, 4);
  const levels = iocs.map((i) => i.confidence_level).filter((n): n is number => typeof n === 'number' && Number.isFinite(n));
  const id = iocs.find((i) => (typeof i.id === 'string' || typeof i.id === 'number') && /^\d{1,12}$/.test(String(i.id)))?.id;
  const times = iocs.map((i) => threatfoxTime(i.last_seen) ?? threatfoxTime(i.first_seen)).filter((t): t is number => t !== null);
  const newest = times.length ? Math.max(...times) : null;
  return {
    families, types, confidence: levels.length ? Math.max(...levels) : null, reference: id !== undefined ? `https://threatfox.abuse.ch/ioc/${id}/` : null,
    lastSeen: newest !== null ? new Date(newest).toISOString() : null,
    ageDays: newest !== null ? Math.max(0, Math.floor((now - newest) / 86_400_000)) : null,
  };
}
