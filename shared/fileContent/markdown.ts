/** Markdown summary of a content analysis: derived data only. No file bytes, no extracted text, no live links. */
import { defang } from '../domain';
import { NOT_AN_ALL_CLEAR } from './score';
import { safeName } from './names';
import type { ContentReport } from './types';

const cell = (s: string) => s.replace(/[|\r\n`]/g, ' ').replace(/\s+/g, ' ').trim();
const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n)}…` : s);

export function contentMarkdown(r: ContentReport, urlNotes: Record<string, string> = {}): string {
  const out: string[] = [];
  out.push(`# Content analysis: ${cell(safeName(r.name, 120))}`, '');
  out.push(`- Type: ${cell(r.typeLabel)} · ${r.size} bytes · SHA-256 \`${r.sha256}\``);
  out.push(`- Files opened: ${r.stats.files} · URLs: ${r.urlTotal}${r.urlsCut ? ` (${r.urlsCut} not listed)` : ''} · findings: ${r.findings.length}`);
  out.push(`- ${NOT_AN_ALL_CLEAR}`, '');
  if (r.truncated.length) { out.push('## Analysis truncated', ...r.truncated.map((t) => `- ${cell(t.limit)}: ${cell(t.detail)}`), ''); }
  if (r.notOpened.length) { out.push('## Not opened', ...r.notOpened.slice(0, 30).map((n) => `- ${cell(clip(safeName(n.entry, 120), 120))}: ${cell(n.reason)}`), ''); }
  out.push('## Findings');
  if (!r.findings.length) out.push('- None.');
  for (const f of r.findings) {
    out.push(`- **${f.severity}** ${cell(f.title)}`);
    for (const e of (f.evidence ?? []).slice(0, 3)) out.push(`  - ${cell(clip(e.entry, 80))}: ${cell(clip(e.excerpt, 120))}`);
  }
  out.push('', '## Files');
  for (const e of r.entries.slice(0, 60)) out.push(`- ${'  '.repeat(Math.min(e.depth, 4))}${cell(clip(e.path.split(' › ').pop() ?? e.path, 80))} (${cell(e.typeLabel)}${e.size !== null ? `, ${e.size} B` : ''}${e.sha256 ? `, sha256 ${e.sha256.slice(0, 16)}…` : ''}${e.flags.length ? `; ${cell(e.flags.join(', '))}` : ''}${e.status === 'not-opened' ? `; not opened: ${cell(e.reason ?? '')}` : ''})`);
  if (r.entries.length > 60) out.push(`- … ${r.entries.length - 60} more`);
  out.push('', '## URLs (defanged)');
  for (const u of r.urls.slice(0, 40)) out.push(`- \`${defang(clip(u.url, 160))}\` · ${cell(u.sources.map((s) => `${s.kind}${s.decoded ? `/${s.decoded}` : ''}`).join(', '))}${urlNotes[u.url] ? ` · ${cell(urlNotes[u.url])}` : ''}`);
  if (!r.urls.length) out.push('- None.');
  if (r.urls.length > 40) out.push(`- … ${r.urls.length - 40} more`);
  return out.join('\n');
}
