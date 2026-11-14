/** RIPEstat pivots: holder and announced prefixes of an ASN. No key, no budget; two requests. */
import { fetchJson } from '../safeFetch';
import type { PivotRoot, RipestatAsn } from '../../../shared/graph/normalize/pivot';

interface AsOverview { data?: { holder?: string | null } }
interface AnnouncedPrefixes { data?: { prefixes?: { prefix?: string }[] | null } }

const url = (call: string, resource: string): string => `https://stat.ripe.net/data/${call}/data.json?resource=${encodeURIComponent(resource)}&sourceapp=spectrix`;

export async function ripestatAsn(entity: PivotRoot): Promise<RipestatAsn> {
  const [overview, announced] = await Promise.all([
    fetchJson<AsOverview>(url('as-overview', entity.value)),
    fetchJson<AnnouncedPrefixes>(url('announced-prefixes', entity.value)),
  ]);
  const list = Array.isArray(announced.data?.prefixes) ? announced.data.prefixes : [];
  return {
    holder: typeof overview.data?.holder === 'string' ? overview.data.holder : null,
    prefixes: list.map((p) => p?.prefix).filter((p): p is string => typeof p === 'string'),
  };
}
