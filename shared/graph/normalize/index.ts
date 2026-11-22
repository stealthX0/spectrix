/** Normalizer registry: one entry per wire type the investigation graph understands (pure). */
import type { GraphDelta, NormalizeCtx, NormalizerKey } from '../types';
import { normalizeCapture } from './capture';
import { normalizeDnsLookup } from './dns';
import { normalizeEmailAddress } from './email';
import { normalizeFileReputation } from './file';
import { normalizeIpLookup } from './ip';
import { normalizePhishingParse } from './phishing';
import { normalizePivot } from './pivot';
import { normalizeCerts } from './ssl';
import { normalizeUrlLookup } from './url';
import { normalizeWhois } from './whois';

export const NORMALIZERS: Record<NormalizerKey, (data: never, ctx: NormalizeCtx) => GraphDelta> = {
  ip: normalizeIpLookup,
  dns: normalizeDnsLookup,
  whois: normalizeWhois,
  ssl: normalizeCerts,
  url: normalizeUrlLookup,
  file: normalizeFileReputation,
  email: normalizeEmailAddress,
  phishing: normalizePhishingParse,
  pivot: normalizePivot,
  capture: normalizeCapture,
};

export function normalize(key: NormalizerKey, data: unknown, ctx: NormalizeCtx): GraphDelta {
  return NORMALIZERS[key](data as never, ctx);
}
