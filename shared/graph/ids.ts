/** Canonical entity / edge ids and the make* helpers for the investigation graph (pure). */
import { normalizeDomain, parseEmail } from '../domain';
import { normalizeHash } from '../fileHash';
import { formatIP, parseIP } from '../ip';
import type { ProviderStatus } from '../types';
import type { Edge, Entity, EntityType, Evidence, GraphStep, Relation } from './types';

const collapse = (s: string): string => s.toLowerCase().replace(/\s+/g, ' ').trim();

/** Canonical value for an entity of the given type, or null when the raw value is not valid for it. */
function canonical(type: EntityType, raw: string): string | null {
  const s = raw.trim();
  if (!s) return null;
  switch (type) {
    case 'domain':
      return normalizeDomain(s.replace(/^\*\./, ''));
    case 'ip': {
      const p = parseIP(s);
      if (!p) return null;
      // An IPv4-mapped IPv6 address (::ffff:a.b.c.d) is the same host as a.b.c.d.
      if (p.version === 6 && p.value >> 32n === 0xffffn) return formatIP(4, p.value & 0xffffffffn);
      return formatIP(p.version, p.value);
    }
    case 'url': {
      let u: URL;
      try {
        u = new URL(s);
      } catch {
        return null;
      }
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
      u.username = '';
      u.password = '';
      u.hash = '';
      // `example.com.` and `example.com` are the same host; a bare `?` is no query at all.
      if (u.hostname.endsWith('.') && !u.hostname.startsWith('[')) u.hostname = u.hostname.replace(/\.+$/, '');
      if (u.search === '') u.search = '';
      return u.href;
    }
    case 'hash':
      return normalizeHash(s)?.hash ?? null;
    case 'email': {
      const e = parseEmail(s);
      return e ? `${e.local}@${e.domain}`.toLowerCase() : null;
    }
    case 'asn': {
      const m = s.match(/^(?:AS)?(\d{1,10})$/i);
      return m ? `AS${Number(m[1])}` : null;
    }
    case 'cert': {
      const v = collapse(s);
      const i = v.indexOf('|');
      if (i < 0 || !v.slice(0, i).trim() || !v.slice(i + 1).trim()) return null;
      return v;
    }
    case 'malware':
    case 'actor':
    case 'campaign': {
      const v = collapse(s);
      return v && v.length <= 120 ? v : null;
    }
    case 'message': {
      const v = s.toLowerCase();
      return /^[a-f0-9]{32}$/.test(v) ? v : null;
    }
  }
}

/** `${type}:${canonical}`, or null when the value is invalid for the type. */
export function entityId(type: EntityType, raw: string): string | null {
  const value = canonical(type, raw);
  return value === null ? null : `${type}:${value}`;
}

/** Raw certificate value to pass to `entityId('cert', …)`. */
export function certValue(issuer: string, serial: string): string {
  return `${issuer}|${serial}`;
}

export function edgeId(from: string, relation: Relation, to: string): string {
  return `${from}|${relation}|${to}`;
}

export function makeEntity(
  type: EntityType,
  raw: string,
  init?: Partial<Pick<Entity, 'label' | 'attrs' | 'tags' | 'firstSeen' | 'lastSeen'>>,
): Entity | null {
  const value = canonical(type, raw);
  if (value === null) return null;
  return {
    id: `${type}:${value}`,
    type,
    value,
    label: value,
    attrs: {},
    tags: [],
    firstSeen: null,
    lastSeen: null,
    ...init,
    expanded: {},
  };
}

export function makeEvidence(init: Pick<Evidence, 'source' | 'basis' | 'collectedAt'> & Partial<Evidence>): Evidence {
  return {
    reliability: 'medium',
    trust: 'derived',
    exactness: 'related',
    firstSeen: null,
    lastSeen: null,
    detail: null,
    link: null,
    ...init,
  };
}

/** Confidence stays 0 until the edge is merged into a graph. */
export function makeEdge(from: string, relation: Relation, to: string, evidence: Evidence[]): Edge {
  return { id: edgeId(from, relation, to), from, to, relation, evidence, confidence: 0 };
}

export function makeStep(init: Pick<GraphStep, 'id' | 'label' | 'source' | 'status' | 'at'> & Partial<GraphStep>): GraphStep {
  return { result: null, detail: null, entityId: null, ...init };
}

/** One visible step per provider: skipped and failed sources are never dropped. */
export function stepsFromProviders(providers: ProviderStatus[], entityId: string | null, at: string): GraphStep[] {
  return providers.map((p) => {
    const base = { id: `${p.name}|${entityId ?? ''}`, label: p.name, source: p.name, entityId, at };
    if (p.skipped) return makeStep({ ...base, status: 'skipped', detail: p.error ?? null });
    if (p.ok) return makeStep({ ...base, status: 'complete', result: 'ok' });
    return makeStep({ ...base, status: 'failed', detail: p.error ?? null });
  });
}
