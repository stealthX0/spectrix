/** An investigation seeded with the analysed file: its content delta plus the URL lookups that completed (pure). */
import type { UrlRow } from '../../shared/fileContent/enrich';
import type { ContentReport } from '../../shared/fileContent/types';
import { mergeDelta, trimSteps } from '../../shared/graph/merge';
import { normalizeFileContent } from '../../shared/graph/normalize/filecontent';
import { normalizeUrlLookup } from '../../shared/graph/normalize/url';
import { emptyGraph, type GraphStep, type Investigation } from '../../shared/graph/types';

export function fileContentInvestigation(report: ContentReport, rows: UrlRow[], now: number, id: string): Investigation {
  const at = new Date(now).toISOString();
  let graph = emptyGraph();
  const steps: GraphStep[] = [];
  const deltas = [
    normalizeFileContent(report, { collectedAt: at }),
    ...rows.flatMap((r) => (r.lookup.status === 'done' ? [normalizeUrlLookup(r.lookup.result, { collectedAt: at })] : [])),
  ];
  for (const delta of deltas) {
    const merged = mergeDelta(graph, delta, now);
    graph = merged.graph;
    steps.push(...merged.steps);
  }
  return { schemaVersion: 1, id, title: report.name.slice(0, 200), seed: { kind: 'file', value: report.sha256 }, createdAt: at, updatedAt: at, graph, steps: trimSteps(steps), notes: '' };
}
