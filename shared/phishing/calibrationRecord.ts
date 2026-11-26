/**
 * Analyst-labelled calibration records.
 *
 * After an investigation the analyst can record their own verdict ("phishing", "BEC / fraud", "suspicious", "legitimate",
 * "unsure").
 * The record keeps only what the verdict engine scores (finding ids, severities, multiplier inputs, check statuses and a
 * few structural facts about the message) so the investigation can be REPLAYED through a newer engine later. It never
 * contains the message body, subjects, addresses, URLs or evidence text. Indicators are replaced by tokens numbered in
 * order of appearance WITHIN the record ("t1", "t2"): the engine still sees that two findings concern the same URL or
 * file, and nothing about the value survives, not even a hash that a dictionary could reverse (26 Nov review, F-18).
 *
 * `npm run calibrate:labels -- <file.json>` replays an exported set and reports agreement (scripts/calibrate-labels.ts).
 */
import type { Finding } from './types';
import type { ParseStageResult } from './parse';
import { isCallToActionLink, type CheckRow, type Verdict, type VerdictLabel } from './verdict';

export const CALIBRATION_SCHEMA = 'spectrix.calibration.v1';

export type AnalystLabel = 'phishing' | 'bec' | 'suspicious' | 'legitimate' | 'unsure';
export const ANALYST_LABELS: { id: AnalystLabel; text: string; hint: string }[] = [
  { id: 'phishing', text: 'Phishing / malicious', hint: 'Credential theft, malware, scam or brand impersonation' },
  { id: 'bec', text: 'BEC / payment fraud', hint: 'Invoice, payment, payroll or gift-card fraud' },
  { id: 'suspicious', text: 'Suspicious', hint: 'Warning signs that should not be cleared, without proof it is malicious' },
  { id: 'legitimate', text: 'Legitimate', hint: 'Genuine mail, including wanted marketing' },
  { id: 'unsure', text: 'Unsure', hint: 'Kept, but not used for agreement' },
];

/** Engine outcomes an analyst label accepts as correct. */
export const ACCEPTED: Record<AnalystLabel, VerdictLabel[]> = {
  phishing: ['malicious', 'suspicious'],
  bec: ['suspicious', 'malicious'],
  // Suspicious is a call to warn, not to block: Malicious over-calls it, and Inconclusive or Likely legitimate miss it.
  suspicious: ['suspicious'],
  legitimate: ['likely_legitimate', 'inconclusive'],
  unsure: [],
};

export interface CalibrationRecord {
  id: string;
  labelledAt: string;
  analyst: AnalystLabel;
  note?: string;
  /** What the engine said when the label was given (for drift reports). */
  engine: { label: VerdictLabel; risk: number; confidence: number; highRisk: string | null };
  /** evidenceCount: how many evidence lines the finding had (some rules need corroboration), never the lines themselves. */
  findings: (Pick<Finding, 'id' | 'dimension' | 'severity' | 'exactness' | 'reliability' | 'trust' | 'source'> & { evidenceCount: number; indicator?: { type: string; value: string } })[];
  checks: { id: string; label: string; status: CheckRow['status']; detail?: string }[];
  /** The few structural facts the engine reads from the parsed message. */
  message: {
    hasForensics: boolean; hasText: boolean; languageSupported: boolean; linkCount: number;
    truncation: { links: boolean; text: boolean; mime: boolean };
    attachments: { inline: boolean; hasHash: boolean }[];
    indicatorCounts: { emails: number; domains: number; ips: number };
    auth: { dmarcPassReported: boolean; dkimAligned: boolean; spfAligned: boolean };
    /** The role of each link, by the same tokens as the finding indicators (the Malicious rules read it). Older records lack it. */
    links?: { token: string; senderOnly: boolean; callToAction: boolean }[];
  };
}

/** Short digest (FNV-1a, 2 x 32 bit) used for the record id only. It is NOT applied to indicator values: unkeyed, it can be reversed by brute force. */
export function digest(value: string): string {
  let h1 = 0x811c9dc5, h2 = 0x01000193 ^ value.length;
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ c, 0x5bd1e995) >>> 0;
  }
  return `h:${h1.toString(16).padStart(8, '0')}${h2.toString(16).padStart(8, '0')}`;
}

export function toCalibrationRecord(a: { analyst: AnalystLabel; note?: string; verdict: Verdict; parse: ParseStageResult; findings: Finding[]; checks: CheckRow[]; now?: Date }): CalibrationRecord {
  const { parse: p, verdict: v } = a;
  const auth = p.forensics?.authentication;
  const tokens = new Map<string, string>();
  const token = (value: string) => { const k = value.toLowerCase(); if (!tokens.has(k)) tokens.set(k, `t${tokens.size + 1}`); return tokens.get(k)!; };
  const findings = a.findings.map((f) => ({
    id: f.id, dimension: f.dimension, severity: f.severity, exactness: f.exactness, reliability: f.reliability, trust: f.trust, source: f.source,
    evidenceCount: f.evidence?.length ?? 0,
    ...(f.indicator ? { indicator: { type: f.indicator.type, value: token(f.indicator.value) } } : {}),
  }));
  const links = p.links.map((l) => ({ token: token(l.normalized), senderOnly: l.sources.every((x) => x === 'sender'), callToAction: isCallToActionLink(l) }));
  const at = (a.now ?? new Date()).toISOString();
  return {
    id: digest(`${at}|${findings.map((f) => f.id).join(',')}|${v.risk}`),
    labelledAt: at, analyst: a.analyst, ...(a.note ? { note: a.note.slice(0, 200) } : {}),
    engine: { label: v.label, risk: v.risk, confidence: v.confidence.score, highRisk: v.highRisk?.id ?? null },
    findings,
    // check labels can name a host or an address ("IP intelligence: 1.2.3.4"): keep only the kind of check
    checks: a.checks.filter((c) => c.status !== 'running').map((c) => ({ id: c.id.replace(/^(sender\.[a-z]+)\..*$/, '$1.x'), label: c.id.split('.').slice(0, 2).join('.'), status: c.status, ...(/not configured/i.test(c.detail ?? '') ? { detail: 'not configured' } : {}) })),
    message: {
      hasForensics: !!p.forensics, hasText: !!p.content.text, languageSupported: p.content.analysis.languageSupported, linkCount: p.links.length,
      truncation: { ...p.truncation },
      attachments: p.attachments.map((x) => ({ inline: !!x.inline, hasHash: !!x.hash })),
      indicatorCounts: { emails: p.indicators.emails.length, domains: p.indicators.domains.length, ips: p.indicators.ips.length },
      auth: { dmarcPassReported: auth?.dmarc?.result === 'pass' && auth.dmarc.trust === 'receiver_reported', dkimAligned: !!auth?.alignment.dkimAligned, spfAligned: !!auth?.alignment.spfAligned },
      links,
    },
  };
}

/** Rebuild just enough of a parsed message for computeVerdict to replay a record. */
export function replayInput(rec: CalibrationRecord): { parse: ParseStageResult; findings: Finding[]; checks: CheckRow[] } {
  const m = rec.message;
  const parse = {
    forensics: m.hasForensics ? { authentication: {
      dmarc: m.auth.dmarcPassReported ? { result: 'pass', trust: 'receiver_reported' } : null,
      alignment: { dkimAligned: m.auth.dkimAligned, spfAligned: m.auth.spfAligned },
    } } : null,
    content: { text: m.hasText ? 'x' : '', analysis: { languageSupported: m.languageSupported } },
    links: m.links?.length === m.linkCount
      ? m.links.map((l) => ({ normalized: l.token, url: l.token, sources: l.senderOnly ? ['sender'] : l.callToAction ? ['form'] : ['text'], text: null }))
      : Array.from({ length: m.linkCount }, () => ({})),
    truncation: m.truncation,
    attachments: m.attachments.map((x, i) => ({ inline: x.inline, filename: `attachment ${i + 1}`, hash: x.hasHash ? 'h' : null })),
    indicators: { emails: Array(m.indicatorCounts.emails).fill({}), domains: Array(m.indicatorCounts.domains).fill({}), ips: Array(m.indicatorCounts.ips).fill({}) },
  } as unknown as ParseStageResult;
  const findings = rec.findings.map(({ evidenceCount, ...f }, i) => ({ title: `${f.id} #${i + 1}`, detail: `${f.id} #${i + 1}`, evidence: Array.from({ length: evidenceCount ?? 0 }, (_, i) => `evidence ${i + 1}`), observedAt: null, ...f })) as unknown as Finding[];
  return { parse, findings, checks: rec.checks as CheckRow[] };
}

/** Validates an imported file; unknown or malformed records are dropped. */
export function parseCalibrationFile(raw: unknown): CalibrationRecord[] {
  const list = Array.isArray(raw) ? raw : raw && typeof raw === 'object' && Array.isArray((raw as { records?: unknown }).records) ? (raw as { records: unknown[] }).records : [];
  return list.filter((r): r is CalibrationRecord => !!r && typeof r === 'object' && typeof (r as CalibrationRecord).analyst === 'string'
    && Array.isArray((r as CalibrationRecord).findings) && Array.isArray((r as CalibrationRecord).checks) && !!(r as CalibrationRecord).message);
}
