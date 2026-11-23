/**
 * What may be saved of a sandbox capture on the analyst's device, and nothing more (pure).
 *
 * Saving is off by default. When the analyst switches "Save capture details on this device" on, a capture is reduced to
 * DERIVED data by toCaptureRecord: findings with short evidence excerpts, the favicon hash, form structure (action host
 * and path, method, input types and names, hidden-field names; never a value), contacted hosts, the redirect chain and
 * cookie names and flags. Security-header grades, the rendered-DOM hash and the script inventory are no longer part of
 * a record; records saved before that change lose those fields when they are read (the allow-list below drops them).
 * Never part of a record: raw or rendered HTML, full page text, script source, header values, cookie values,
 * screenshots, anything typed in the live view, the Live URL. A screenshot or raw HTML is stored separately, and only
 * through its own explicit action (src/lib/captureStore.ts).
 *
 * parseCaptureRecord rebuilds a record field by field on the way out of storage, so a damaged or hand-edited record
 * comes back cleaned and capped, or as null.
 */
import type { SandboxCaptureResult } from './pageCapture';
import { defangText } from './phishing/report';
import { combinationLines, conclusiveId, validCombination } from './conclusive';
import type { Combination, UrlSeverity } from './types';

export const RECORD_LIMITS = { findings: 60, evidence: 6, excerpt: 300, hosts: 150, forms: 20, inputs: 40, hidden: 30, chain: 20, downloads: 20, title: 200, text: 600 } as const;

/** `combination`: the conclusive-tier signals (A to C) with capped evidence, re-validated on every read; else null. */
export interface StoredFinding { id: string; severity: UrlSeverity; title: string; detail: string | null; confidence: string | null; evidence: string[]; combination: Combination | null }
export interface StoredForm { actionHost: string | null; actionPath: string | null; method: string; crossSite: boolean; scriptedAction: boolean; inputs: { type: string; name: string | null }[]; hiddenNames: string[]; hasPassword: boolean; hasCard: boolean; hasOtp: boolean }

export interface CaptureRecord {
  schemaVersion: 1;
  id: string;
  savedAt: string;
  capturedAt: string;
  url: string;
  finalUrl: string | null;
  status: number | null;
  title: string;
  findings: StoredFinding[];
  hashes: { favicon: string | null };
  forms: StoredForm[];
  hosts: string[];
  redirectChain: { url: string; status: number | null }[];
  cookies: { name: string; secure: boolean; httpOnly: boolean; sameSite: string | null }[];
  downloads: { host: string; fileName: string | null; contentType: string | null; bytes: number | null }[];
  truncated: string[];
  /** Set only by an explicit "Save screenshot" / raw-HTML action. */
  screenshotId: string | null;
  rawHtmlId: string | null;
}

export interface CaptureSummary { id: string; savedAt: string; url: string; title: string; findings: number; high: number; hasScreenshot: boolean; hasRawHtml: boolean }

const SEVERITIES: readonly UrlSeverity[] = ['critical', 'high', 'medium', 'low', 'info'];
type Raw = Record<string, unknown>;
const isObj = (v: unknown): v is Raw => !!v && typeof v === 'object' && !Array.isArray(v);
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const str = (v: unknown, max: number): string => (typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, max) : '');
const strOrNull = (v: unknown, max: number): string | null => str(v, max) || null;
const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const bool = (v: unknown): boolean => v === true;
const sha = (v: unknown): string | null => (typeof v === 'string' && /^[a-f0-9]{64}$/.test(v) ? v : null);
const httpUrl = (v: unknown): string | null => {
  const s = str(v, 2048);
  try { const u = new URL(s); return u.protocol === 'http:' || u.protocol === 'https:' ? u.href : null; } catch { return null; }
};
const host = (v: unknown): string | null => { const s = str(v, 260).toLowerCase(); return /^[a-z0-9.:[\]-]+$/.test(s) ? s : null; };

function finding(raw: unknown): StoredFinding | null {
  if (!isObj(raw)) return null;
  const severity = SEVERITIES.find((s) => s === raw.severity);
  const id = str(raw.id, 80);
  if (!severity || !id) return null;
  return {
    id, severity, title: str(raw.title, RECORD_LIMITS.text), detail: strOrNull(raw.detail, RECORD_LIMITS.text),
    confidence: ['low', 'medium', 'high'].includes(String(raw.confidence)) ? String(raw.confidence) : null,
    evidence: arr(raw.evidence).slice(0, RECORD_LIMITS.evidence).map((e) => str(e, RECORD_LIMITS.excerpt)).filter(Boolean),
    combination: /^sandbox-(?:conclusive|partial)-/.test(id) ? validCombination(raw.combination) : null,
  };
}

/** The conclusive combinations of a record (validated, and only on the matching finding id). */
export const recordConclusive = (r: CaptureRecord): Combination[] =>
  r.findings.flatMap((f) => (f.combination?.conclusive && f.id === conclusiveId(f.combination.technique) ? [f.combination] : []));

function form(raw: unknown): StoredForm | null {
  if (!isObj(raw)) return null;
  return {
    actionHost: host(raw.actionHost), actionPath: strOrNull(raw.actionPath, 200), method: str(raw.method, 10) || 'get',
    crossSite: bool(raw.crossSite), scriptedAction: bool(raw.scriptedAction),
    inputs: arr(raw.inputs).slice(0, RECORD_LIMITS.inputs).filter(isObj).map((i) => ({ type: str(i.type, 30) || 'text', name: strOrNull(i.name, 80) })),
    hiddenNames: arr(raw.hiddenNames).slice(0, RECORD_LIMITS.hidden).map((n) => str(n, 80)).filter(Boolean),
    hasPassword: bool(raw.hasPassword), hasCard: bool(raw.hasCard), hasOtp: bool(raw.hasOtp),
  };
}

/**
 * Rebuilds a record from untrusted data (storage, or a capture result being saved) with an explicit allow-list of
 * fields. Anything not listed here, such as page text, raw HTML, script source, header values or a screenshot, is
 * dropped even if present in the input.
 */
export function parseCaptureRecord(raw: unknown): CaptureRecord | null {
  if (!isObj(raw) || raw.schemaVersion !== 1) return null;
  const id = str(raw.id, 64);
  const url = httpUrl(raw.url);
  if (!/^c-[a-z0-9-]{4,60}$/.test(id) || !url) return null;
  const hashes = isObj(raw.hashes) ? raw.hashes : {};
  return {
    schemaVersion: 1, id, url,
    savedAt: str(raw.savedAt, 40), capturedAt: str(raw.capturedAt, 40),
    finalUrl: httpUrl(raw.finalUrl), status: num(raw.status), title: str(raw.title, RECORD_LIMITS.title),
    findings: arr(raw.findings).slice(0, RECORD_LIMITS.findings).map(finding).filter((f): f is StoredFinding => !!f),
    hashes: { favicon: sha(hashes.favicon) },
    forms: arr(raw.forms).slice(0, RECORD_LIMITS.forms).map(form).filter((f): f is StoredForm => !!f),
    hosts: [...new Set(arr(raw.hosts).map(host).filter((h): h is string => !!h))].slice(0, RECORD_LIMITS.hosts),
    redirectChain: arr(raw.redirectChain).slice(0, RECORD_LIMITS.chain).filter(isObj).map((h) => ({ url: httpUrl(h.url), status: num(h.status) })).filter((h): h is { url: string; status: number | null } => !!h.url),
    cookies: arr(raw.cookies).slice(0, 20).filter(isObj).map((c) => ({ name: str(c.name, 80), secure: bool(c.secure), httpOnly: bool(c.httpOnly), sameSite: strOrNull(c.sameSite, 10) })),
    downloads: arr(raw.downloads).slice(0, RECORD_LIMITS.downloads).filter(isObj).map((d) => ({ host: host(d.host) ?? '', fileName: strOrNull(d.fileName, 200), contentType: strOrNull(d.contentType, 80), bytes: num(d.bytes) })),
    truncated: arr(raw.truncated).slice(0, 20).map((t) => str(t, 160)).filter(Boolean),
    screenshotId: typeof raw.screenshotId === 'string' && raw.screenshotId === id ? id : null,
    rawHtmlId: typeof raw.rawHtmlId === 'string' && raw.rawHtmlId === id ? id : null,
  };
}

/** The derived-only record for a capture result. Null when there is nothing captured to save. */
export function toCaptureRecord(result: SandboxCaptureResult, id: string, savedAt: string): CaptureRecord | null {
  const c = result.capture;
  if (!c || result.status !== 'captured') return null;
  return parseCaptureRecord({
    schemaVersion: 1, id, savedAt, capturedAt: result.capturedAt, url: result.url, finalUrl: c.finalUrl, status: c.status, title: c.title,
    findings: result.signals,
    hashes: { favicon: c.favicon?.sha256 ?? null },
    forms: c.forms,
    hosts: c.hosts, redirectChain: c.documents, cookies: c.cookies,
    downloads: c.downloads, truncated: c.truncated, screenshotId: null, rawHtmlId: null,
  });
}

export function summarizeRecord(r: CaptureRecord): CaptureSummary {
  return {
    id: r.id, savedAt: r.savedAt, url: r.url, title: r.title,
    findings: r.findings.filter((f) => f.severity !== 'info').length, high: r.findings.filter((f) => f.severity === 'high' || f.severity === 'critical').length,
    hasScreenshot: r.screenshotId !== null, hasRawHtml: r.rawHtmlId !== null,
  };
}

/** A new capture id: c-<time>-<random>. */
export const newCaptureId = (now: number, rand: () => number = Math.random): string => `c-${now.toString(36)}-${rand().toString(36).slice(2, 8) || '0000'}`;

/**
 * A Markdown summary of a capture for a ticket or report: derived findings and the favicon hash only, every URL and host
 * defanged (hxxp, [.]), everything on one line per item and in code spans where it is an indicator.
 */
export function captureMarkdown(r: CaptureRecord): string {
  const flat = (v: string | number) => defangText(String(v)).replace(/\s*[\r\n]+\s*/g, ' ');
  const md = (v: string | number) => flat(v).replace(/[\\<>[\]|*_`]/g, (ch) => `\\${ch}`);
  const code = (v: string) => `\`${flat(v).replace(/`/g, "'")}\``;
  const out = [
    `# Sandbox capture: ${code(r.url)}`, '',
    `- Captured: ${md(r.capturedAt)}`,
    `- Final URL: ${r.finalUrl ? code(r.finalUrl) : 'unknown'}${r.status !== null ? ` (HTTP ${r.status})` : ''}`,
    `- Page title: ${md(r.title) || 'none'}`, '',
    'Indicators are defanged. A capture with no findings does not mean the site is safe: pages can detect automated or datacenter browsers and show them different content.', '',
  ];
  const conclusive = recordConclusive(r);
  if (conclusive.length) {
    out.push('## Verdict from page evidence', '');
    for (const c of conclusive) {
      out.push(`- **Malicious** from page evidence alone. Conclusive: ${md(c.name)}. Every required signal matched on the same page; this verdict comes from the rendered page, not from a threat feed.`);
      for (const line of combinationLines(c)) out.push(`  - ${code(line)}`);
    }
    out.push('');
  }
  out.push('## Findings', '');
  if (!r.findings.length) out.push('None.');
  for (const f of r.findings) {
    out.push(`- **${md(f.severity)}** ${md(f.title)}${f.confidence ? ` (${md(f.confidence)} confidence)` : ''}${f.detail ? `: ${md(f.detail)}` : ''}`);
    for (const e of f.evidence) out.push(`  - evidence: ${code(e)}`);
  }
  if (r.hashes.favicon) out.push('', '## Hashes (SHA-256)', '', `- favicon: ${code(r.hashes.favicon)}`);
  out.push('', '## Forms', '');
  if (!r.forms.length) out.push('None.');
  for (const f of r.forms) out.push(`- ${md(f.method.toUpperCase())} to ${f.actionHost ? code(`${f.actionHost}${f.actionPath ?? ''}`) : 'no readable action'}${f.crossSite ? ' (another site)' : ''}: inputs ${md(f.inputs.map((i) => `${i.type}${i.name ? ` ${i.name}` : ''}`).join(', ') || 'none')}${f.hiddenNames.length ? `; hidden ${md(f.hiddenNames.join(', '))}` : ''}`);
  out.push('', '## Redirect chain', '');
  for (const h of r.redirectChain) out.push(`- ${code(h.url)}${h.status !== null ? ` (HTTP ${h.status})` : ''}`);
  out.push('', `## Contacted hosts (${r.hosts.length})`, '', ...r.hosts.map((h) => `- ${code(h)}`));
  if (r.truncated.length) out.push('', '## Capture limits reached', '', ...r.truncated.map((t) => `- ${md(t)}`));
  return out.join('\n') + '\n';
}
