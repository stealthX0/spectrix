/** Seed detection and the expansion plan for each entity type (pure). */
import { detectInput } from '../domain';
import { registrableOf } from '../phishing/domains';
import type { PhishingInput } from '../phishing/types';
import { PIVOT_SOURCES } from './sources';
import type { Entity, NormalizerKey, SeedKind } from './types';

/** URL and e-mail lookups and every pivot are POST with a JSON body, so indicators stay out of request URLs. */
export interface PlanStep {
  /** `${sourceId}:${entity.id}` */
  id: string;
  label: string;
  sourceId: string;
  path: string;
  method: 'GET' | 'POST';
  params?: Record<string, string>;
  body?: unknown;
  normalizer: NormalizerKey;
  /** Contacts the target itself (for example, follows a URL's redirects). */
  active: boolean;
  /** Spends a scarce provider quota. */
  costly: boolean;
  /** Run when this step does not succeed. */
  fallback?: PlanStep;
}

const HEADER_LINE = /^(received|from|to|subject|date|message-id|return-path):/i;
const FRESH_MS = 24 * 3_600_000;

export function detectSeed(raw: string): { kind: SeedKind; value: string } | null {
  if (/[\r\n]/.test(raw) && raw.split(/\r?\n/).filter((line) => HEADER_LINE.test(line)).length >= 2) return { kind: 'message', value: raw };
  const { kind, value } = detectInput(raw);
  switch (kind) {
    case 'ipv4':
    case 'ipv6':
      return { kind: 'ip', value };
    case 'domain':
    case 'url':
    case 'hash':
    case 'email':
    case 'asn':
      return { kind, value };
    default:
      return null;
  }
}

/** The one endpoint every pivot source is reached through. */
export const PIVOT_PATH = '/api/graph/pivot';

type StepInit = Pick<PlanStep, 'sourceId' | 'label' | 'path' | 'normalizer'> & Partial<Pick<PlanStep, 'params' | 'body' | 'method' | 'active' | 'costly'>>;

export function planFor(
  entity: Pick<Entity, 'id' | 'type' | 'value' | 'expanded'>,
  opts: { now: number; allowActive?: boolean; deep?: boolean },
): PlanStep[] {
  const step = (init: StepInit, suffix = ''): PlanStep => ({ id: `${init.sourceId}:${entity.id}${suffix}`, method: 'GET', active: false, costly: false, ...init });
  const v = entity.value;
  const steps: PlanStep[] = [];

  switch (entity.type) {
    case 'ip':
      steps.push(step({ sourceId: 'ip-lookup', label: 'IP lookup', path: '/api/ip/lookup', method: 'POST', body: { q: v }, normalizer: 'ip' }));
      break;
    case 'domain':
      steps.push(step({ sourceId: 'dns', label: 'DNS records', path: '/api/dns/lookup', method: 'POST', body: { name: v, type: 'ALL' }, normalizer: 'dns' }));
      if (registrableOf(v) === v) steps.push(step({ sourceId: 'whois', label: 'WHOIS / RDAP', path: '/api/domain/whois', method: 'POST', body: { domain: v }, normalizer: 'whois' }));
      steps.push(step({ sourceId: 'ssl', label: 'Certificate Transparency', path: '/api/domain/ssl', method: 'POST', body: { domain: v, subdomains: '1' }, normalizer: 'ssl' }));
      break;
    case 'url':
      steps.push(step({ sourceId: 'url-lookup', label: 'URL lookup and redirect trace', path: '/api/url/lookup', method: 'POST', body: { q: v }, normalizer: 'url', active: true }));
      break;
    case 'hash':
      steps.push(step({ sourceId: 'file-hash', label: 'File reputation', path: '/api/file/hash', method: 'POST', body: { hash: v }, normalizer: 'file' }));
      break;
    case 'email':
      steps.push({
        ...step({ sourceId: 'email-reputation', label: 'Email reputation (IPQualityScore)', path: '/api/email/ipqs', method: 'POST', body: { email: v }, normalizer: 'email' }),
        fallback: step({ sourceId: 'email-reputation', label: 'Email check (UserCheck)', path: '/api/email/usercheck', method: 'POST', body: { email: v }, normalizer: 'email' }, ':fallback'),
      });
      break;
    default:
      break;
  }

  for (const src of PIVOT_SOURCES) {
    if (!src.types.includes(entity.type)) continue;
    steps.push(step({ sourceId: src.id, label: src.label, path: PIVOT_PATH, method: 'POST', body: { source: src.id, type: entity.type, value: v }, normalizer: 'pivot', costly: src.costly }));
  }

  return steps.filter((s) => {
    if (s.active && !opts.allowActive) return false;
    if (s.costly && !opts.deep) return false;
    const last = entity.expanded[s.sourceId];
    if (last !== undefined) {
      const t = Date.parse(last);
      if (!Number.isNaN(t) && opts.now - t < FRESH_MS) return false;
    }
    return true;
  });
}

/** Used once for a message seed. The text is never stored, so a message entity cannot be re-expanded. */
export function messagePlan(input: PhishingInput): PlanStep {
  return { id: 'phishing-parse:seed', label: 'Message parse', sourceId: 'phishing-parse', path: '/api/phishing/parse', method: 'POST', body: input, normalizer: 'phishing', active: false, costly: false };
}
