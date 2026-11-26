/** An investigation seeded with the analysed file: its content delta plus the URL lookups that completed (pure). */
import type { UrlRow } from '../../shared/fileContent/enrich';
import type { ContentReport } from '../../shared/fileContent/types';
import { mergeDelta, trimSteps } from '../../shared/graph/merge';
import { normalizeFileContent } from '../../shared/graph/normalize/filecontent';
import { normalizeUrlLookup } from '../../shared/graph/normalize/url';
import { makeStep } from '../../shared/graph/ids';
import { SRC } from '../../shared/graph/sources';
import { redactUrl } from '../../shared/fileContent/urls';
import { emptyGraph, type GraphStep, type Investigation } from '../../shared/graph/types';

/**
 * `redact` (default true) replaces token-like query values in the file's URLs. Lookup results for such URLs carry the
 * full address, so with redaction on they are left out of the graph, and a step says how many.
 */
export function fileContentInvestigation(report: ContentReport, rows: UrlRow[], now: number, id: string, opts: { redact?: boolean } = {}): Investigation {
  const redact = opts.redact ?? true;
  const at = new Date(now).toISOString();
  let graph = emptyGraph();
  const steps: GraphStep[] = [];
  const done = rows.filter((r) => r.lookup.status === 'done');
  const withheld = redact ? done.filter((r) => redactUrl(r.record.url) !== r.record.url) : [];
  const deltas = [
    normalizeFileContent(report, { collectedAt: at }, { redact }),
    ...done.filter((r) => !withheld.includes(r)).flatMap((r) => (r.lookup.status === 'done' ? [normalizeUrlLookup(r.lookup.result, { collectedAt: at })] : [])),
  ];
  if (withheld.length) deltas.push({ entities: [], edges: [], steps: [makeStep({ id: 'file-content|redacted-lookups', label: 'Lookups of token-bearing URLs left out', source: SRC.fileContent, status: 'skipped', detail: `${withheld.length} URL lookup(s) were not added because their addresses carry tokens or e-mail addresses (redaction is on).`, at })] });
  for (const delta of deltas) {
    const merged = mergeDelta(graph, delta, now);
    graph = merged.graph;
    steps.push(...merged.steps);
  }
  return { schemaVersion: 1, id, title: report.name.slice(0, 200), seed: { kind: 'file', value: report.sha256 }, createdAt: at, updatedAt: at, graph, steps: trimSteps(steps), notes: '' };
}
