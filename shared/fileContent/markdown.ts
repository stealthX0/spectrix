/**
 * Markdown summary of a content analysis: derived data only, safe to paste into a ticket or wiki that renders Markdown.
 * Every value from the file (names, evidence excerpts, URLs) is escaped or put in inline code, URLs are defanged and
 * carry no credentials, so the export holds no live link, image or HTML. Token-like query values are redacted by default.
 */
import { defang } from '../domain';
import { inertUrls } from './decode';
import { NOT_AN_ALL_CLEAR } from './score';
import { safeName } from './names';
import type { ContentReport } from './types';
import { redactUrl } from './urls';

/** One line of plain text with every Markdown and HTML metacharacter escaped. */
export const mdText = (s: string): string => s.replace(/[\r\n]+/g, ' ').replace(/\s+/g, ' ').trim().replace(/[\\`*_[\]()!<>#|~{}+=-]/g, '\\$&').replace(/^(\d+)\./, '$1\\.');
/** Inline code: Markdown is not interpreted inside it. Backticks are removed so the span cannot be closed early. */
export const mdCode = (s: string): string => { const t = s.replace(/[\r\n]+/g, ' ').replace(/`+/g, "'").replace(/\s+/g, ' ').trim(); return t ? `\`${t}\`` : "''"; };
const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n)}…` : s);

export interface MarkdownOptions { /** Replace query values that look like tokens or e-mail addresses with "REDACTED" (default true). */ redact?: boolean }

export function contentMarkdown(r: ContentReport, urlNotes: Record<string, string> = {}, o: MarkdownOptions = {}): string {
  const redact = o.redact ?? true;
  const url = (u: string) => defang(redact ? redactUrl(u) : u);
  // evidence excerpts are extracted text: made inert (defanged, no credentials, tokens redacted) and kept in code spans
  const excerpt = (s: string) => mdCode(clip(inertUrls(redact ? s.replace(/\bhxxps?:\/\/[^\s`]{1,400}|\bhttps?:\/\/[^\s`]{1,400}/gi, (m) => redactUrl(m)) : s), 120));
  const out: string[] = [];
  out.push(`# Content analysis: ${mdText(safeName(r.name, 120))}`, '');
  out.push(`- Type: ${mdText(r.typeLabel)} · ${r.size} bytes · SHA-256 \`${r.sha256}\``);
  out.push(`- Files opened: ${r.stats.files} · URLs: ${r.urlTotal}${r.urlsCut ? ` (${r.urlsCut} not listed)` : ''} · findings: ${r.findings.length}${r.complete ? '' : ' · partial result'}`);
  out.push(`- ${mdText(NOT_AN_ALL_CLEAR)}`);
  if (redact) out.push('- Query values that look like tokens or e-mail addresses are shown as REDACTED.');
  out.push('');
  if (r.truncated.length) { out.push('## Analysis truncated', ...r.truncated.map((t) => `- ${mdCode(t.limit)}: ${mdText(t.detail)}`), ''); }
  if (r.notOpened.length) { out.push('## Not opened', ...r.notOpened.slice(0, 30).map((n) => `- ${mdCode(inertUrls(clip(safeName(n.entry, 120), 120)))}: ${mdText(n.reason)}`), ''); }
  out.push('## Findings');
  if (!r.findings.length) out.push('- None.');
  for (const f of r.findings) {
    out.push(`- **${f.severity}** ${mdText(f.title)}`);
    for (const e of (f.evidence ?? []).slice(0, 3)) out.push(`  - ${mdCode(inertUrls(clip(e.entry, 80)))}: ${excerpt(e.excerpt)}`);
  }
  out.push('', '## Files');
  for (const e of r.entries.slice(0, 60)) out.push(`- ${'  '.repeat(Math.min(e.depth, 4))}${mdCode(inertUrls(clip(e.path.split(' › ').pop() ?? e.path, 80)))} (${mdText(e.typeLabel)}${e.size !== null ? `, ${e.size} B` : ''}${e.sha256 ? `, sha256 ${e.sha256.slice(0, 16)}…` : ''}${e.flags.length ? `; ${mdText(e.flags.join(', '))}` : ''}${e.status === 'not-opened' ? `; not opened: ${mdText(e.reason ?? '')}` : ''})`);
  if (r.entries.length > 60) out.push(`- … ${r.entries.length - 60} more`);
  out.push('', '## URLs (defanged)');
  for (const u of r.urls.slice(0, 40)) out.push(`- ${mdCode(clip(url(u.url), 160))} · ${mdText(u.sources.map((s) => `${s.kind}${s.decoded ? `/${s.decoded}` : ''}`).join(', '))}${urlNotes[u.url] ? ` · ${mdText(urlNotes[u.url])}` : ''}`);
  if (!r.urls.length) out.push('- None.');
  if (r.urls.length > 40) out.push(`- … ${r.urls.length - 40} more`);
  return out.join('\n');
}
