/** OTX (LevelBlue / AlienVault): pulses and passive DNS for a domain or IP. Fixed host; needs OTX_API_KEY; two requests. */
import { fetchJson } from '../safeFetch';
import type { Env } from '../env';
import { registrableOf } from '../../../shared/phishing/domains';
import type { OtxAnswer, OtxPdnsRow, OtxPulse, PivotRoot } from '../../../shared/graph/normalize/pivot';

interface OtxGeneral { pulse_info?: { pulses?: OtxPulse[] | null } | null }
interface OtxPassiveDns { passive_dns?: OtxPdnsRow[] | null }

/** Upstream requests per pivot; the caller draws the `otx` budget once for each. */
export const OTX_REQUESTS = 2;
const MAX_ROWS = 200;

/** OTX files indicators as `IPv4`, `IPv6`, `domain` (registrable) or `hostname` (anything below one). */
function section(entity: PivotRoot): string {
  if (entity.type === 'ip') return entity.value.includes(':') ? 'IPv6' : 'IPv4';
  return registrableOf(entity.value) === entity.value ? 'domain' : 'hostname';
}

const list = <T>(a: T[] | null | undefined): T[] => (Array.isArray(a) ? a.filter((x) => typeof x === 'object' && x !== null).slice(0, MAX_ROWS) : []);

export async function otxIndicator(env: Env, entity: PivotRoot): Promise<OtxAnswer> {
  const base = `https://otx.alienvault.com/api/v1/indicators/${section(entity)}/${encodeURIComponent(entity.value)}`;
  const headers = { 'X-OTX-API-KEY': env.OTX_API_KEY ?? '' };
  const [general, pdns] = await Promise.all([
    fetchJson<OtxGeneral>(`${base}/general`, { headers }),
    fetchJson<OtxPassiveDns>(`${base}/passive_dns`, { headers }),
  ]);
  return { pulses: list(general.pulse_info?.pulses), passiveDns: list(pdns.passive_dns) };
}
