/**
 * The generated PBQ reports all live in one file, docs/pbq-reports.md, one marked section per report. Each script
 * replaces only its own section, so the others stay as they were last generated.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

export const REPORTS_DOC = 'docs/pbq-reports.md';

/** Section ids in the order they appear in the file. */
export const REPORT_SECTIONS = ['audit-consistency', 'audit-realism', 'audit-solver', 'audit-deep', 'audit-mutation', 'difficulty-current', 'difficulty-report', 'content-mix'] as const;
export type ReportSection = (typeof REPORT_SECTIONS)[number];

const HEAD = `# PBQ generated reports

Every section below is written by a script; do not edit them by hand (the next run overwrites the section). Each
section names the command that regenerates it. Hand-written PBQ docs: \`docs/pbq-guide.md\` (how the lab works and how
to maintain it), \`docs/pbq-content.md\` (objective coverage, source ledger, open questions), \`docs/pbq-history.md\`
(build log and audit history) and \`docs/pbq-samples.md\` (one generated PBQ per template).
`;

const start = (id: string) => `<!-- report:${id} -->`;
const end = (id: string) => `<!-- /report:${id} -->`;

/** Moves every Markdown heading one level down (outside code fences) so a standalone report nests under the file title. */
export function demoteHeadings(md: string): string {
  let fence = false;
  return md.split('\n').map((l) => {
    if (/^\s*```/.test(l)) fence = !fence;
    return !fence && /^#{1,5} /.test(l) ? `#${l}` : l;
  }).join('\n');
}

/** Writes one report section (a standalone Markdown document; its headings are demoted one level). */
export function writeReportSection(id: ReportSection, markdown: string, file = REPORTS_DOC): void {
  let doc = existsSync(file) ? readFileSync(file, 'utf8') : HEAD;
  for (const s of REPORT_SECTIONS) if (!doc.includes(start(s))) doc = `${doc.trimEnd()}\n\n${start(s)}\n${end(s)}\n`;
  const block = `${start(id)}\n${demoteHeadings(markdown.trim())}\n${end(id)}`;
  doc = doc.replace(new RegExp(`${start(id)}[\\s\\S]*?${end(id)}`), () => block);
  writeFileSync(file, doc.endsWith('\n') ? doc : `${doc}\n`);
}
