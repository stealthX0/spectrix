/**
 * File content analysis → graph delta (pure): `file → contains_link → url` for the extracted URLs and
 * `embedded file → contained_in → container` for the hashes of files found inside. Observed from the bytes, never a
 * verdict. Derived data only: no file bytes and no extracted text. Caps are visible steps.
 */
import { safeName } from '../../fileContent/names';
import type { ContentReport } from '../../fileContent/types';
import { redactUrl } from '../../fileContent/urls';
import { makeEdge, makeEntity, makeEvidence, makeStep } from '../ids';
import { SRC } from '../sources';
import type { Edge, Entity, GraphDelta, NormalizeCtx } from '../types';

export const FILE_GRAPH_LIMITS = { urls: 100, embedded: 50, notOpenedSteps: 20 } as const;

/** `redact` (default true): URL entities keep host and path, with token-like and e-mail query values replaced by REDACTED. */
export function normalizeFileContent(report: ContentReport, ctx: NormalizeCtx, opts: { redact?: boolean } = {}): GraphDelta {
  const redact = opts.redact ?? true;
  const at = ctx.collectedAt;
  const root = makeEntity('hash', report.sha256, { attrs: { name: safeName(report.name, 120), size: report.size, fileType: report.typeLabel } });
  const entities = new Map<string, Entity>();
  const edges: Edge[] = [];
  const steps = [];
  if (!root) return { entities: [], edges: [], steps: [makeStep({ id: 'file-content', label: 'File content analysis', source: SRC.fileContent, status: 'failed', detail: 'The file has no valid SHA-256.', at })] };
  entities.set(root.id, root);
  const ev = (detail: string) => makeEvidence({ source: SRC.fileContent, basis: 'observed', reliability: 'medium', collectedAt: at, detail: detail.slice(0, 240) });

  for (const u of report.urls.slice(0, FILE_GRAPH_LIMITS.urls)) {
    const e = makeEntity('url', redact ? redactUrl(u.url) : u.url);
    if (!e) continue;
    entities.set(e.id, entities.get(e.id) ?? e);
    const s = u.sources[0];
    edges.push(makeEdge(root.id, 'contains_link', e.id, [ev(`${safeName(s?.entry ?? report.name, 100)} (${s?.kind ?? 'text'}${s?.decoded ? `, ${s.decoded}` : ''}${u.hits > 1 ? `; ${u.hits} occurrences` : ''})`)]));
  }
  if (report.urls.length > FILE_GRAPH_LIMITS.urls) {
    steps.push(makeStep({ id: 'graph-cap|file-content-urls', label: 'File URLs not added to the graph', source: SRC.fileContent, status: 'skipped', detail: `${report.urls.length - FILE_GRAPH_LIMITS.urls} of ${report.urls.length} listed URLs were left out (limit ${FILE_GRAPH_LIMITS.urls}); the ranked top are shown.`, entityId: root.id, at }));
  }
  if (report.urlsCut > 0) {
    steps.push(makeStep({ id: 'graph-cap|file-content-urls-cut', label: 'Extra URLs found but not kept', source: SRC.fileContent, status: 'skipped', detail: `${report.urlsCut} more URLs were found than the analysis keeps.`, entityId: root.id, at }));
  }

  const pathToEntry = new Map(report.entries.map((e) => [e.path, e]));
  for (const f of report.embedded.slice(0, FILE_GRAPH_LIMITS.embedded)) {
    const child = makeEntity('hash', f.sha256, { attrs: { name: safeName(f.entry.split(' › ').pop() ?? f.entry, 120), size: f.size, fileType: f.typeLabel }, tags: [f.why.split(' ')[0]] });
    if (!child) continue;
    entities.set(child.id, entities.get(child.id) ?? child);
    const node = pathToEntry.get(f.entry);
    const parent = node && node.parent !== null ? report.entries[node.parent] : null;
    let parentId = root.id;
    if (parent?.sha256 && parent.sha256 !== report.sha256) {
      const pe = makeEntity('hash', parent.sha256, { attrs: { name: safeName(parent.path.split(' › ').pop() ?? parent.path, 120), fileType: parent.typeLabel } });
      if (pe) { entities.set(pe.id, entities.get(pe.id) ?? pe); parentId = pe.id; }
    }
    if (child.id !== parentId) edges.push(makeEdge(child.id, 'contained_in', parentId, [ev(`${safeName(f.entry, 140)} (${f.why})`)]));
  }
  if (report.embedded.length > FILE_GRAPH_LIMITS.embedded) {
    steps.push(makeStep({ id: 'graph-cap|file-content-embedded', label: 'Embedded files not added to the graph', source: SRC.fileContent, status: 'skipped', detail: `${report.embedded.length - FILE_GRAPH_LIMITS.embedded} of ${report.embedded.length} embedded files were left out (limit ${FILE_GRAPH_LIMITS.embedded}).`, entityId: root.id, at }));
  }

  report.notOpened.slice(0, FILE_GRAPH_LIMITS.notOpenedSteps).forEach((n, i) => steps.push(makeStep({ id: `file-content|not-opened|${i}`, label: `Not opened: ${safeName(n.entry, 100)}`, source: SRC.fileContent, status: 'skipped', detail: n.reason, entityId: root.id, at })));
  for (const t of report.truncated) steps.push(makeStep({ id: `file-content|truncated|${t.limit}`, label: `Analysis truncated: ${t.limit}`, source: SRC.fileContent, status: 'skipped', detail: t.detail, entityId: root.id, at }));
  steps.push(makeStep({ id: 'file-content', label: 'File content analysis', source: SRC.fileContent, status: 'complete', result: `${report.stats.files} file(s), ${report.urlTotal} URL(s), ${report.findings.length} finding(s)${report.complete ? '' : '; partial'}`, entityId: root.id, at }));
  return { entities: [...entities.values()], edges, steps };
}
