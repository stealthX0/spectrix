/** Pivot sources → graph delta (pure). The worker builds the delta with the `*Delta` functions; the browser reads it with `normalizePivot`. */
import type { ProviderStatus } from '../../types';
import { makeEdge, makeEntity, makeEvidence, stepsFromProviders } from '../ids';
import { reliabilityOf, SRC } from '../sources';
import type { AttributionClaim, Edge, Entity, EntityType, GraphDelta, NormalizeCtx } from '../types';

/** Response of `GET /api/graph/pivot`. */
export interface PivotResult {
  source: string;
  entity: { id: string; type: EntityType; value: string };
  delta: GraphDelta;
  providers: ProviderStatus[];
}

/** The entity a pivot was asked about. */
export type PivotRoot = Pick<Entity, 'type' | 'value'>;

/** The worker's delta plus one visible step per provider, so a skipped or failed source is never an empty clean result. */
export function normalizePivot(data: PivotResult, ctx: NormalizeCtx): GraphDelta {
  return { ...data.delta, steps: [...data.delta.steps, ...stepsFromProviders(data.providers, data.entity.id, ctx.collectedAt)] };
}

const EMPTY = (): GraphDelta => ({ entities: [], edges: [], steps: [] });

/** abuse.ch dates look like `2020-12-08 13:36:27 UTC`, `2019-01-19 13:59:06` or `2019-01-19` (all UTC); anything else becomes null. */
export function abusechDate(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const m = raw.trim().match(/^(\d{4}-\d{2}-\d{2})(?:[ T](\d{2}:\d{2}:\d{2})(?: ?UTC|Z)?)?$/);
  if (!m) return null;
  const t = Date.parse(`${m[1]}T${m[2] ?? '00:00:00'}Z`);
  return Number.isNaN(t) ? null : new Date(t).toISOString();
}

const time = (s: string): number => Date.parse(s);
const earliest = (a: string | null, b: string | null): string | null => (a === null ? b : b === null ? a : time(b) < time(a) ? b : a);
const latest = (a: string | null, b: string | null): string | null => (a === null ? b : b === null ? a : time(b) > time(a) ? b : a);
const httpLink = (raw: unknown, prefix: string): string | null => (typeof raw === 'string' && raw.startsWith(prefix) ? raw : null);
const clean = (raw: unknown): string => (typeof raw === 'string' ? raw.replace(/\s+/g, ' ').trim() : '');
/** Upstream free text kept on an entity or as a tag: collapsed and clipped. */
const TEXT_MAX = 120;
const text = (raw: unknown): string | null => clean(raw).slice(0, TEXT_MAX) || null;

/** Collects entities and dated edges; a repeated edge keeps the widest date range and the first link. */
function collector(root: Entity, source: string, ctx: NormalizeCtx) {
  const entities = new Map<string, Entity>([[root.id, root]]);
  const edges = new Map<string, Edge>();
  return {
    put(e: Entity | null): string | null {
      if (!e) return null;
      if (!entities.has(e.id)) entities.set(e.id, e);
      return e.id;
    },
    link(from: string | null, relation: Edge['relation'], to: string | null, seen: { first?: string | null; last?: string | null; detail?: string | null; link?: string | null } = {}): void {
      if (!from || !to || from === to) return;
      const first = seen.first ?? null;
      const last = seen.last ?? null;
      const edge = makeEdge(from, relation, to, []);
      const old = edges.get(edge.id)?.evidence[0];
      edge.evidence = [makeEvidence({
        source, basis: 'reported', reliability: reliabilityOf(source), collectedAt: ctx.collectedAt,
        firstSeen: earliest(old?.firstSeen ?? null, first),
        lastSeen: latest(old?.lastSeen ?? null, last),
        detail: old?.detail ?? seen.detail ?? null,
        link: old?.link ?? seen.link ?? null,
      })];
      edges.set(edge.id, edge);
    },
    delta: (): GraphDelta => ({ entities: [...entities.values()], edges: [...edges.values()], steps: [] }),
  };
}

/* ------------------------------------------------------------------ ThreatFox */

/** One item of ThreatFox's `data` array; every field is optional because the response is not ours. */
export interface ThreatfoxIoc {
  id?: string | number; ioc?: string; threat_type_desc?: string | null;
  malware_printable?: string | null; malware_malpedia?: string | null;
  confidence_level?: number | null; first_seen?: string | null; last_seen?: string | null; reference?: string | null;
}

/** Tag on any indicator ThreatFox lists, named family or not. */
export const THREATFOX_LISTED_TAG = 'threatfox:listed';

/**
 * ThreatFox IOCs for the indicator → `member_of_family` edges to malware entities.
 * `threatfoxConfidence` (0–100, the highest of the matching IOCs) is set on the indicator: it rates the IOC, not the family.
 * Any listing at all tags the indicator `threatfox:listed`, so an IOC without a named family is not mistaken for a clean result.
 */
export function threatfoxDelta(entity: PivotRoot, iocs: ThreatfoxIoc[], ctx: NormalizeCtx): GraphDelta {
  const listed = iocs.filter((i) => typeof i === 'object' && i !== null);
  if (listed.length === 0) return EMPTY();
  const named = listed.filter((i) => typeof i.malware_printable === 'string' && i.malware_printable.trim() !== '' && !/^unknown( malware)?$/i.test(i.malware_printable.trim()));
  const levels = listed.map((i) => i.confidence_level).filter((n): n is number => typeof n === 'number' && Number.isFinite(n));
  const root = makeEntity(entity.type, entity.value, { attrs: levels.length ? { threatfoxConfidence: Math.max(...levels) } : {}, tags: [THREATFOX_LISTED_TAG] });
  if (!root) return EMPTY();
  const c = collector(root, SRC.threatfox, ctx);
  for (const i of named) {
    const name = clean(i.malware_printable);
    const malware = c.put(makeEntity('malware', name, { label: name, attrs: { malpedia: httpLink(i.malware_malpedia, 'https://malpedia.caad.fkie.fraunhofer.de/') } }));
    const detail = [i.threat_type_desc, typeof i.confidence_level === 'number' ? `confidence ${i.confidence_level}%` : null].filter(Boolean).join(', ') || null;
    const link = httpLink(i.reference, 'https://') ?? (i.id !== undefined && /^\d+$/.test(String(i.id)) ? `https://threatfox.abuse.ch/ioc/${i.id}/` : null);
    c.link(root.id, 'member_of_family', malware, { first: abusechDate(i.first_seen), last: abusechDate(i.last_seen), detail, link });
  }
  return c.delta();
}

/* ------------------------------------------------------------------ URLhaus */

/** The parts of URLhaus's payload, host and URL answers the graph reads. */
export interface UrlhausAnswer {
  query_status?: string;
  /** Payload and host queries: listed URLs. */
  urls?: { url?: string; url_status?: string | null; threat?: string | null; date_added?: string | null; firstseen?: string | null; lastseen?: string | null; urlhaus_reference?: string | null }[] | null;
  /** URL query: files the URL served. */
  payloads?: { firstseen?: string | null; response_sha256?: string | null; response_md5?: string | null; file_type?: string | null; signature?: string | null }[] | null;
  urlhaus_reference?: string | null;
}

export const URLHAUS_MAX_RESULTS = 25;
const rows = <T>(a: T[] | null | undefined): T[] => (Array.isArray(a) ? a.filter((x) => typeof x === 'object' && x !== null).slice(0, URLHAUS_MAX_RESULTS) : []);
const urlhausRef = (raw: unknown): string | null => httpLink(raw, 'https://urlhaus.abuse.ch/');

/**
 * hash → URLs that delivered it; domain or IP → listed URLs on that host; URL → hashes of the files it served.
 * At most 25 results are read.
 */
export function urlhausDelta(entity: PivotRoot, answer: UrlhausAnswer, ctx: NormalizeCtx): GraphDelta {
  const root = makeEntity(entity.type, entity.value);
  if (!root) return EMPTY();
  const c = collector(root, SRC.urlhaus, ctx);

  if (root.type === 'url') {
    for (const p of rows(answer.payloads)) {
      const digest = p.response_sha256 || p.response_md5;
      if (typeof digest !== 'string') continue;
      const hash = c.put(makeEntity('hash', digest, { attrs: { fileType: text(p.file_type), signature: text(p.signature) } }));
      c.link(root.id, 'delivers', hash, { first: abusechDate(p.firstseen), detail: text(p.signature), link: urlhausRef(answer.urlhaus_reference) });
    }
  } else {
    for (const u of rows(answer.urls)) {
      if (typeof u.url !== 'string') continue;
      const threat = text(u.threat);
      const url = c.put(makeEntity('url', u.url, { attrs: { urlhausStatus: text(u.url_status) }, tags: threat ? [`threat:${threat}`] : [] }));
      const seen = { first: abusechDate(u.firstseen ?? u.date_added), last: abusechDate(u.lastseen), detail: threat, link: urlhausRef(u.urlhaus_reference) };
      c.link(url, root.type === 'hash' ? 'delivers' : 'hosted_on', root.id, seen);
    }
  }
  const delta = c.delta();
  return delta.edges.length ? delta : EMPTY();
}

/* ------------------------------------------------------------------ RIPEstat */

/** What the worker reads from RIPEstat's `as-overview` and `announced-prefixes` for one ASN. */
export interface RipestatAsn { holder: string | null; prefixes: string[] }

export const RIPESTAT_MAX_PREFIXES = 25;

/** ASN → `holder` and `prefixes` (comma-joined, at most 25) on the ASN itself. No edges. */
export function ripestatDelta(entity: PivotRoot, asn: RipestatAsn, _ctx: NormalizeCtx): GraphDelta {
  const prefixes = [...new Set(asn.prefixes.filter((p) => typeof p === 'string' && /^[0-9a-f.:]+\/\d{1,3}$/i.test(p)))].slice(0, RIPESTAT_MAX_PREFIXES);
  const holder = typeof asn.holder === 'string' && asn.holder.trim() ? asn.holder.trim().slice(0, 200) : null;
  if (!holder && prefixes.length === 0) return EMPTY();
  const root = makeEntity(entity.type, entity.value, { attrs: { holder, prefixes: prefixes.length ? prefixes.join(', ') : null } });
  return root ? { entities: [root], edges: [], steps: [] } : EMPTY();
}

/* ------------------------------------------------------------------ urlscan.io */

/** One item of urlscan's search `results`. */
export interface UrlscanHit {
  task?: { time?: string | null; uuid?: string | null } | null;
  page?: { domain?: string | null; ip?: string | null; asn?: string | null; asnname?: string | null } | null;
}

const isoDate = (raw: unknown): string | null => {
  if (typeof raw !== 'string') return null;
  const t = Date.parse(raw);
  return Number.isNaN(t) ? null : new Date(t).toISOString();
};

/**
 * Past scans of a domain or IP → `resolves_to` (page domain → page IP) and `announced_by` (page IP → ASN), dated by scan time.
 * Scans whose page is neither the domain nor the IP asked about are ignored.
 */
export function urlscanDelta(entity: PivotRoot, hits: UrlscanHit[], ctx: NormalizeCtx): GraphDelta {
  const root = makeEntity(entity.type, entity.value);
  if (!root) return EMPTY();
  const c = collector(root, SRC.urlscan, ctx);
  for (const h of hits) {
    if (typeof h !== 'object' || h === null || !h.page) continue;
    const domain = typeof h.page.domain === 'string' ? makeEntity('domain', h.page.domain) : null;
    const ip = typeof h.page.ip === 'string' ? makeEntity('ip', h.page.ip) : null;
    if (domain?.id !== root.id && ip?.id !== root.id) continue;
    const at = isoDate(h.task?.time);
    const uuid = h.task?.uuid;
    const seen = { first: at, last: at, link: typeof uuid === 'string' && /^[0-9a-f-]{36}$/i.test(uuid) ? `https://urlscan.io/result/${uuid}/` : null };
    c.link(c.put(domain), 'resolves_to', c.put(ip), seen);
    const asn = ip && typeof h.page.asn === 'string' ? makeEntity('asn', h.page.asn, { attrs: { org: text(h.page.asnname) } }) : null;
    if (asn) c.link(ip!.id, 'announced_by', c.put(asn), seen);
  }
  const delta = c.delta();
  return delta.edges.length ? delta : EMPTY();
}

/* ------------------------------------------------------------------ OTX */

/** One pulse of OTX's `general` section (`pulse_info.pulses`). Pulses are written by OTX users, so every field is free text. */
export interface OtxPulse { id?: string | null; name?: string | null; adversary?: string | null; tags?: string[] | null }
/** One row of OTX's `passive_dns` section. `address` is an IP for A and AAAA rows and a host name for the rest. */
export interface OtxPdnsRow { hostname?: string | null; address?: string | null; record_type?: string | null; first?: string | null; last?: string | null }
/** What the worker reads from OTX for one indicator. */
export interface OtxAnswer { pulses: OtxPulse[]; passiveDns: OtxPdnsRow[] }

export const OTX_MAX_ROWS = 50;
export const OTX_MAX_PULSES = 10;
const OTX_NAME_MAX = 80;

/** OTX times are UTC and usually carry no zone (`2019-03-12T15:44:45`). */
const otxDate = (raw: unknown): string | null => {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  const s = raw.trim();
  return isoDate(/(?:Z|[+-]\d{2}:?\d{2})$/i.test(s) ? s : `${s.replace(' ', 'T')}Z`);
};

/**
 * Passive DNS rows → dated `resolves_to` (host → address); rows that involve neither the domain nor the IP asked about are ignored.
 * Pulses → `pulse:<name>` tags and the attr `otxPulses` on the indicator, and one actor claim per pulse adversary.
 * A claim is not a node: `applyAttribution` decides, in the browser, whether it is corroborated.
 */
export function otxDelta(entity: PivotRoot, answer: OtxAnswer, ctx: NormalizeCtx): GraphDelta {
  const pulses = answer.pulses.filter((p) => typeof p === 'object' && p !== null);
  const names = [...new Set(pulses.map((p) => clean(p.name).slice(0, OTX_NAME_MAX)).filter(Boolean))].slice(0, OTX_MAX_PULSES);
  const root = makeEntity(entity.type, entity.value, { tags: names.map((n) => `pulse:${n}`), attrs: pulses.length ? { otxPulses: pulses.length } : {} });
  if (!root) return EMPTY();
  const c = collector(root, SRC.otxPdns, ctx);
  let read = 0;
  for (const row of answer.passiveDns) {
    if (read >= OTX_MAX_ROWS) break;
    if (typeof row !== 'object' || row === null) continue;
    const host = typeof row.hostname === 'string' ? makeEntity('domain', row.hostname) : null;
    const ip = typeof row.address === 'string' ? makeEntity('ip', row.address) : null;
    if (!host || !ip || (host.id !== root.id && ip.id !== root.id)) continue;
    read++;
    c.link(c.put(host), 'resolves_to', c.put(ip), { first: otxDate(row.first), last: otxDate(row.last), detail: clean(row.record_type).slice(0, 10) || null });
  }
  const delta = c.delta();

  const claims: AttributionClaim[] = [];
  for (const p of pulses) {
    const name = clean(p.adversary);
    // An unusable name is skipped, as anywhere else in the graph.
    if (!makeEntity('actor', name) || claims.some((k) => k.name.toLowerCase() === name.toLowerCase())) continue;
    claims.push({ kind: 'actor', name, source: SRC.otxPulse, subjectId: root.id, confidence: null });
  }
  if (delta.edges.length === 0 && pulses.length === 0) return EMPTY();
  return claims.length ? { ...delta, claims } : delta;
}

/* ------------------------------------------------------------------ VirusTotal relationships */

/** One object of VirusTotal's `resolutions` relationship. `date` is in Unix seconds. */
export interface VtResolution { attributes?: { date?: number | null; host_name?: string | null; ip_address?: string | null } | null }
/** One object of VirusTotal's `communicating_files` relationship: a file seen contacting the domain or IP when it was run. */
export interface VtFile {
  id?: string | null;
  attributes?: {
    sha256?: string | null; meaningful_name?: string | null;
    last_analysis_stats?: { malicious?: number | null; suspicious?: number | null; harmless?: number | null; undetected?: number | null } | null;
    popular_threat_classification?: { suggested_threat_label?: string | null } | null;
  } | null;
}

export const VT_MAX_ROWS = 40;
const VT_TEXT_MAX = 120;

/** Unix seconds → ISO; anything that is not a plausible time becomes null. */
const unixDate = (raw: unknown): string | null => {
  if (typeof raw !== 'number' || !Number.isFinite(raw) || raw <= 0) return null;
  const d = new Date(raw * 1000);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
};

/** Passive DNS → dated `resolves_to` (host → address). Rows that involve neither the domain nor the IP asked about are ignored. */
export function vtResolutionsDelta(entity: PivotRoot, rows: VtResolution[], ctx: NormalizeCtx): GraphDelta {
  const root = makeEntity(entity.type, entity.value);
  if (!root) return EMPTY();
  const c = collector(root, SRC.virustotal, ctx);
  let read = 0;
  for (const row of rows) {
    if (read >= VT_MAX_ROWS) break;
    const a = typeof row === 'object' && row !== null ? row.attributes : null;
    if (typeof a !== 'object' || a === null) continue;
    const host = typeof a.host_name === 'string' ? makeEntity('domain', a.host_name) : null;
    const ip = typeof a.ip_address === 'string' ? makeEntity('ip', a.ip_address) : null;
    if (!host || !ip || (host.id !== root.id && ip.id !== root.id)) continue;
    read++;
    const at = unixDate(a.date);
    c.link(c.put(host), 'resolves_to', c.put(ip), { first: at, last: at });
  }
  const delta = c.delta();
  return delta.edges.length ? delta : EMPTY();
}

/**
 * Communicating files → `communicates_with` (file → the domain or IP). The detection count and threat label are
 * attributes of the file: they rate the file, not the host, and no malware family is inferred from the label.
 */
export function vtFilesDelta(entity: PivotRoot, rows: VtFile[], ctx: NormalizeCtx): GraphDelta {
  const root = makeEntity(entity.type, entity.value);
  if (!root) return EMPTY();
  const c = collector(root, SRC.virustotal, ctx);
  let read = 0;
  for (const row of rows) {
    if (read >= VT_MAX_ROWS) break;
    if (typeof row !== 'object' || row === null) continue;
    const a = typeof row.attributes === 'object' && row.attributes !== null ? row.attributes : {};
    const sha = typeof a.sha256 === 'string' ? a.sha256 : typeof row.id === 'string' ? row.id : '';
    const stats = a.last_analysis_stats;
    const count = (n: unknown): number => (typeof n === 'number' && Number.isFinite(n) && n > 0 ? Math.floor(n) : 0);
    const malicious = count(stats?.malicious);
    const engines = malicious + count(stats?.suspicious) + count(stats?.harmless) + count(stats?.undetected);
    const label = clean(a.popular_threat_classification?.suggested_threat_label).slice(0, VT_TEXT_MAX);
    const file = makeEntity('hash', sha, {
      attrs: { name: clean(a.meaningful_name).slice(0, VT_TEXT_MAX) || null, vtMalicious: stats ? malicious : null, vtThreatLabel: label || null },
    });
    // Only a SHA-256 names the file the same way everywhere else in the graph.
    if (!file || file.value.length !== 64) continue;
    read++;
    c.link(c.put(file), 'communicates_with', root.id, {
      detail: stats && engines > 0 ? `${malicious} of ${engines} engines flag the file` : null,
      link: `https://www.virustotal.com/gui/file/${file.value}`,
    });
  }
  const delta = c.delta();
  return delta.edges.length ? delta : EMPTY();
}
