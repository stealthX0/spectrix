/**
 * What the URL, capture and hash lookups add to a file: pure types and functions only. The lookups run elsewhere
 * (src/lib/fileContentPipeline.ts) through the existing endpoints; this turns their results into findings and one
 * overview line. A clean result adds nothing and takes nothing away from the file's own findings.
 */
import { defang } from '../domain';
import type { FileReputation, UrlLookup } from '../types';
import { CREDENTIAL_GROUP, combinedAssessment } from '../pageAnalysis';
import type { SandboxCaptureResult } from '../pageCapture';
import { safeName } from './names';
import type { ContentFinding, EmbeddedFile, UrlRecord } from './types';

export type Step<T> =
  | { status: 'idle' }
  | { status: 'queued' }
  | { status: 'running' }
  | { status: 'done'; result: T }
  | { status: 'skipped'; reason: string }
  | { status: 'failed'; reason: string };

export interface UrlRow {
  record: UrlRecord;
  lookup: Step<UrlLookup>;
  capture: Step<SandboxCaptureResult>;
}
export interface HashRow {
  file: EmbeddedFile;
  lookup: Step<FileReputation>;
}

/** Providers that answered, and the ones that were skipped, failed or are not configured: never an empty clean result. */
export function providerSummary(l: UrlLookup): { answered: number; total: number; notAnswered: { name: string; why: string }[] } {
  const na = l.providers.filter((p) => !p.ok).map((p) => ({ name: p.name, why: p.skipped ? (p.error ?? 'skipped') : (p.error ?? 'failed') }));
  return { answered: l.providers.filter((p) => p.ok).length, total: l.providers.length, notAnswered: na };
}

const find = (severity: ContentFinding['severity'], title: string, detail: string, rows: { entry: string; excerpt: string }[]): ContentFinding =>
  ({ rule: 'url-enrichment', severity, title, detail, evidence: rows.slice(0, 5) });

/** File-level findings from the lookups. They can raise the file's level; clean results contribute nothing. */
export function enrichmentFindings(urls: UrlRow[], hashes: HashRow[]): ContentFinding[] {
  const out: ContentFinding[] = [];
  // A link's verdict includes its rendered page when there is one (the same rules as URL Intelligence), so a page that is
  // conclusive from page evidence (credential harvesting, device-code phishing) makes the link malicious here too.
  const verdictOf = (u: UrlRow) => {
    if (u.lookup.status !== 'done') return null;
    const c = u.capture.status === 'done' && u.capture.result.status === 'captured' && u.capture.result.capture ? u.capture.result : null;
    return c ? combinedAssessment(u.lookup.result, c.signals, c.capture).verdict : u.lookup.result.verdict;
  };
  const mal = urls.filter((u) => verdictOf(u) === 'malicious');
  const sus = urls.filter((u) => verdictOf(u) === 'suspicious');
  const row = (u: UrlRow) => ({ entry: safeName(u.record.sources[0]?.entry ?? 'file', 140), excerpt: defang(u.record.url).slice(0, 200) });
  if (mal.length) out.push(find('high', `${mal.length} link${mal.length === 1 ? '' : 's'} in the file ${mal.length === 1 ? 'is' : 'are'} reported malicious`, 'Threat-intelligence sources or local checks classify these addresses as malicious.', mal.map(row)));
  if (sus.length) out.push(find('medium', `${sus.length} link${sus.length === 1 ? '' : 's'} in the file look${sus.length === 1 ? 's' : ''} suspicious`, 'Heuristics or intelligence sources flag these addresses.', sus.map(row)));
  const cred = urls.filter((u) => u.capture.status === 'done' && u.capture.result.status === 'captured' && u.capture.result.signals.some((s) => s.group === CREDENTIAL_GROUP));
  if (cred.length) out.push(find('high', `${cred.length} rendered page${cred.length === 1 ? ' shows' : 's show'} a credential form`, 'A remote browser loaded the linked page and found a form that collects credentials or codes.', cred.map(row)));
  const hit = hashes.filter((h) => h.lookup.status === 'done' && ((h.lookup.result.virustotal?.malicious ?? 0) > 0 || h.lookup.result.malwarebazaar?.observed));
  if (hit.length) out.push(find('high', `${hit.length} embedded file${hit.length === 1 ? ' is' : 's are'} known to malware databases`, 'The hash of a file extracted from this one matches VirusTotal detections or MalwareBazaar.', hit.map((h) => ({ entry: safeName(h.file.entry, 140), excerpt: `${h.file.typeLabel}, sha256 ${h.file.sha256.slice(0, 16)}…` }))));
  return out;
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** One line for the whole file, e.g. "The file contains 14 URLs; 2 look malicious or suspicious; 1 rendered page shows a credential form". */
export function overviewLine(total: number, urls: UrlRow[], hashes: HashRow[]): string {
  const parts = [`The file contains ${plural(total, 'URL')}`];
  const looked = urls.filter((u) => u.lookup.status === 'done').length;
  const bad = urls.filter((u) => u.lookup.status === 'done' && (u.lookup.result.verdict === 'malicious' || u.lookup.result.verdict === 'suspicious')).length;
  if (looked) parts.push(bad ? `${bad} ${bad === 1 ? 'looks' : 'look'} malicious or suspicious` : `${looked} checked, none flagged (this does not make them safe)`);
  const cap = urls.filter((u) => u.capture.status === 'done' && u.capture.result.status === 'captured');
  const cred = cap.filter((u) => u.capture.status === 'done' && u.capture.result.signals.some((s) => s.group === CREDENTIAL_GROUP)).length;
  if (cap.length) parts.push(cred ? `${plural(cred, 'rendered page')} ${cred === 1 ? 'shows' : 'show'} a credential form` : `${plural(cap.length, 'page')} rendered, no credential form found`);
  const skipped = urls.filter((u) => u.lookup.status === 'skipped' || u.lookup.status === 'failed' || u.capture.status === 'skipped' || u.capture.status === 'failed').length;
  if (skipped) parts.push(`${plural(skipped, 'URL')} had a lookup or capture skipped or failed`);
  const known = hashes.filter((h) => h.lookup.status === 'done' && ((h.lookup.result.virustotal?.malicious ?? 0) > 0 || h.lookup.result.malwarebazaar?.observed)).length;
  if (known) parts.push(`${plural(known, 'embedded file')} known to malware databases`);
  return `${parts.join('; ')}.`;
}
