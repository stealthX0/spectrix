/**
 * Content analysis of an e-mail attachment, in the phishing investigation's terms. The browser opens each attachment it
 * holds with the same content analysis as the File page (shared/fileContent: text, macros, scripts, links, embedded
 * files; machine translation of foreign-language wording first), and this turns the report into Findings and visible
 * CheckResults for the verdict engine.
 *
 * One fact must not count twice, so a file's content traits are folded into at most two findings: its structural traits
 * (`attachment_content_traits`, the worst severity, every title as evidence) and its lure wording
 * (`attachment_lure_wording`). An analysis that timed out or crashed is itself suspicious (`attachment_content_traits`,
 * medium), as on the File page. A step that could not run, or wording that could not be translated, is a visible check
 * row, never a clean one. Pure: no DOM, no network, no clock.
 */
import { stoppedFinding, type ContentStop } from '../fileContent/score';
import type { ContentFinding, ContentReport, UrlRecord } from '../fileContent/types';
import type { FileTranslation } from '../fileContent/wording';
import { CATEGORY_LABELS, type ContentCategoryId } from './content';
import { check, makeFinding } from './findings';
import type { CheckResult, Finding, Severity } from './types';

export interface ContentSubject { index: number; filename: string | null; sha256: string | null }

/** How one attachment's content analysis ended. `translation` is set when its wording was sent for translation. */
export type AttachmentContentOutcome =
  | { status: 'done'; report: ContentReport; translation?: FileTranslation | null }
  | { status: 'stopped'; stop: ContentStop }
  | { status: 'not_run'; reason: string };

const SRC = 'content-analysis';
/** Money asks the message-body rules report, by wording category: [category, finding id, title, detail]. */
const MONEY_ASKS: [string, string, string, string][] = [
  ['payroll', 'content_payroll_diversion', 'Asks to change payroll or direct-deposit details', 'Payroll diversion attacks impersonate an employee to move their salary to an attacker account. Verify with the employee in person or by phone.'],
  ['payment_redirection', 'content_payment_redirection', 'Asks to pay into new or changed bank details', 'Changing where money is paid is the core of invoice and supplier fraud. Confirm any change of bank details by phone, using a number you already hold.'],
  ['gift_card', 'content_gift_card_request', 'Asks for gift cards', 'Requests for gift-card codes are almost always fraud.'],
];

const RANK: Record<string, number> = { high: 3, medium: 2, low: 1, info: 0 };
/** Rules whose findings are not about the file itself: lookups are reported by their own stages. */
const NOT_FILE = new Set(['url-enrichment']);
const label = (s: ContentSubject) => s.filename ?? (s.sha256 ? `${s.sha256.slice(0, 12)}…` : `attachment ${s.index + 1}`);
const indicator = (s: ContentSubject): Finding['indicator'] => (s.sha256 ? { type: 'hash', value: s.sha256 } : { type: 'filename', value: s.filename ?? `attachment ${s.index + 1}` });
const worst = (list: ContentFinding[]): ContentFinding['severity'] => list.reduce<ContentFinding['severity']>((m, f) => (RANK[f.severity] > RANK[m] ? f.severity : m), 'info');
const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const line = (f: ContentFinding) => clip(`${f.severity}: ${f.title}`, 200);

/** The file's own content findings worth scoring (no info notes, no lookup results). */
export function scoredContentFindings(report: ContentReport): ContentFinding[] {
  return report.findings.filter((f) => f.severity !== 'info' && !NOT_FILE.has(f.rule));
}

/** Findings and check rows for one attachment's content analysis. */
export function attachmentContentResult(s: ContentSubject, o: AttachmentContentOutcome): { findings: Finding[]; checks: CheckResult[] } {
  const name = label(s);
  const id = `attach.${s.index}.content`;
  const title = `Content analysis: ${name}`;
  if (o.status === 'not_run') return { findings: [], checks: [check(id, 'attachments', title, 'skipped', null, o.reason)] };
  // a worker that never loaded read nothing: a visible gap, not a sign about the file
  if (o.status === 'stopped' && o.stop === 'unavailable') return { findings: [], checks: [check(id, 'attachments', title, 'skipped', null, stoppedFinding('unavailable').detail ?? 'The analysis did not run.')] };
  if (o.status === 'stopped') {
    const f = stoppedFinding(o.stop);
    if (o.stop === 'cancelled') return { findings: [], checks: [check(id, 'attachments', title, 'skipped', 'cancelled', f.detail ?? 'Cancelled.')] };
    return {
      findings: [makeFinding({ id: 'attachment_content_traits', dimension: 'attachment', severity: 'medium', title: `${f.title}: ${name}`, detail: f.detail ?? f.title, source: SRC, exactness: 'exact', reliability: 'medium', indicator: indicator(s) })],
      checks: [check(id, 'attachments', title, 'failed', o.stop === 'timeout' ? 'time limit reached' : 'analysis failed', f.detail)],
    };
  }

  const r = o.report;
  const scored = scoredContentFindings(r);
  const wording = scored.filter((f) => f.rule === 'lure-wording');
  const traits = scored.filter((f) => f.rule !== 'lure-wording');
  const findings: Finding[] = [];
  if (traits.length) {
    const sev = worst(traits) as Severity;
    findings.push(makeFinding({
      id: 'attachment_content_traits', dimension: 'attachment', severity: sev,
      title: `Inside ${name}: ${traits[0].title}${traits.length > 1 ? ` (+${traits.length - 1} more)` : ''}`,
      detail: `The attachment was opened in your browser and its content read (text, macros, scripts, links and embedded files; nothing was run). ${traits.length} suspicious trait${traits.length === 1 ? '' : 's'} found: ${traits.slice(0, 4).map((f) => f.title).join('; ')}${traits.length > 4 ? '; …' : ''}.`,
      source: SRC, exactness: 'exact', reliability: sev === 'high' ? 'high' : 'medium', indicator: indicator(s),
      evidence: traits.slice(0, 6).map(line),
    }));
  }
  if (wording.length) {
    const sev = worst(wording) as Severity;
    findings.push(makeFinding({
      id: 'attachment_lure_wording', dimension: 'attachment', severity: sev,
      title: `${name}: ${wording[0].title}`,
      detail: `${wording[0].detail ?? ''} Read from the text inside the attachment.`.trim(),
      source: SRC, exactness: 'exact', reliability: 'medium', indicator: indicator(s),
      evidence: (wording[0].evidence ?? []).slice(0, 4).map((e) => clip(e.excerpt, 200)),
    }));
  }

  // A money ask written inside the attachment is the same fraud as one in the body ("update my direct deposit" in a PDF
  // is how payroll diversion gets past body filters): it is reported under the same finding id, so it scores, groups and
  // feeds the high-risk patterns exactly as the body version would. The evidence says where it was read.
  for (const [cat, fid, ftitle, fdetail] of MONEY_ASKS) {
    const w = wording.find((f) => f.categories?.includes(cat));
    if (!w) continue;
    const ev = (w.evidence ?? []).filter((e) => e.excerpt.startsWith(`${CATEGORY_LABELS[cat as ContentCategoryId]}:`)).slice(0, 3).map((e) => clip(e.excerpt, 200));
    findings.push(makeFinding({
      id: fid, dimension: 'content', severity: 'medium', title: `${ftitle} (in the attachment ${name})`,
      detail: `${fdetail} The request is written inside the attachment, not the message body.`,
      source: SRC, exactness: 'exact', reliability: 'medium', indicator: indicator(s), evidence: ev.length ? ev : [`read from the text of ${name}`],
    }));
  }

  const notes: string[] = [];
  if (!r.complete) notes.push('Partial: a limit was reached, a part could not be opened, or the wording could not be read, so this is not an all-clear.');
  if (r.urlTotal) notes.push(`${r.urlTotal} URL${r.urlTotal === 1 ? '' : 's'} found inside (sent to the link investigation).`);
  const translated = o.translation?.status === 'translated';
  if (translated) notes.push(o.translation!.detail);
  const checks: CheckResult[] = [check(id, 'attachments', title, 'complete', scored.length ? `${scored.length} trait${scored.length === 1 ? '' : 's'}, highest ${worst(scored)}` : 'no suspicious traits found', notes.join(' ') || 'Opened in your browser; nothing was run. No suspicious traits is not proof of safety.')];
  if (o.translation && o.translation.status !== 'not_needed') {
    const t = o.translation;
    checks.push(check(`attach.${s.index}.translate`, 'attachments', `Wording translation: ${name}`,
      translated ? 'complete' : t.status === 'unsupported' ? 'skipped' : 'failed',
      translated ? `from ${t.language.name}` : `${t.language.name}: not translated`, clip(t.detail, 600)));
  }
  return { findings, checks };
}

/**
 * The attachment URLs worth investigating, best first, across every analysed attachment: each file's ranked URLs merged by
 * rank (the content analysis ranks templates, macros, scripts and form actions above plain text), duplicates dropped.
 */
export function rankedAttachmentUrls(reports: ContentReport[], max = 20): UrlRecord[] {
  const seen = new Set<string>();
  return reports.flatMap((r) => r.urls).sort((a, b) => b.rank - a.rank).filter((u) => (seen.has(u.url) ? false : (seen.add(u.url), true))).slice(0, max);
}
