import { Icon } from '../../components/icons';
import type { GraphFilter } from '../../../shared/graph/query';
import type { Graph, Relation } from '../../../shared/graph/types';

const FIELD = 'h-8 rounded-lg border border-line2 bg-bg2 px-2 text-xs focus:border-teal/60';

function MultiSelect<T extends string>({ label, options, value, onChange, format = (v) => v }: { label: string; options: T[]; value: T[] | undefined; onChange: (v: T[] | undefined) => void; format?: (v: T) => string }) {
  const on = new Set(value ?? []);
  const toggle = (v: T) => {
    const next = new Set(on);
    if (next.has(v)) next.delete(v);
    else next.add(v);
    onChange(next.size ? options.filter((o) => next.has(o)) : undefined);
  };
  return (
    <details className="relative">
      <summary className={`${FIELD} flex cursor-pointer list-none items-center gap-1.5 ${on.size ? 'border-teal/50 text-teal' : 'text-muted'}`}>
        {label}{on.size ? ` (${on.size})` : ''} <Icon name="chevron" size={12} />
      </summary>
      <div className="absolute left-0 top-9 z-20 max-h-64 w-56 overflow-auto rounded-lg border border-line2 bg-panel p-2 shadow-lg">
        {options.length === 0 && <p className="text-xs text-faint">Nothing to filter yet.</p>}
        {options.map((o) => (
          <label key={o} className="flex cursor-pointer items-center gap-2 rounded px-1.5 py-1 text-xs hover:bg-overlay/[.04]">
            <input type="checkbox" checked={on.has(o)} onChange={() => toggle(o)} /> {format(o)}
          </label>
        ))}
      </div>
    </details>
  );
}

const toIso = (date: string, endOfDay: boolean): string | undefined => (date ? `${date}T${endOfDay ? '23:59:59.999' : '00:00:00.000'}Z` : undefined);

/** One row of filters above the graph. Every control narrows which connections are shown; nothing is deleted. */
export function FilterBar({ graph, filter, onChange, shown, total }: { graph: Graph; filter: GraphFilter; onChange: (f: GraphFilter) => void; shown: number; total: number }) {
  const edges = Object.values(graph.edges);
  const relations = [...new Set(edges.map((e) => e.relation))].sort();
  const sources = [...new Set(edges.flatMap((e) => e.evidence.map((ev) => ev.source)))].sort();
  const active = !!(filter.relations || filter.sources || filter.from || filter.to || filter.minConfidence !== undefined);
  const set = (patch: Partial<GraphFilter>) => onChange({ ...filter, ...patch });

  return (
    <div className="mb-3 flex flex-wrap items-center gap-2 rounded-xl border border-line bg-panel/90 p-2">
      <Icon name="filter" size={14} className="ml-1 text-muted" />
      <MultiSelect<Relation> label="Relation" options={relations} value={filter.relations} onChange={(v) => set({ relations: v })} format={(r) => r.replace(/_/g, ' ')} />
      <MultiSelect<string> label="Source" options={sources} value={filter.sources} onChange={(v) => set({ sources: v })} />
      <label className="flex items-center gap-1.5 text-xs text-muted">
        Confidence
        <select className={FIELD} value={filter.minConfidence ?? ''} onChange={(e) => set({ minConfidence: e.target.value === '' ? undefined : Number(e.target.value) })}>
          <option value="">Any</option>
          <option value="0.5">Medium or higher</option>
          <option value="0.8">High only</option>
        </select>
      </label>
      <label className="flex items-center gap-1.5 text-xs text-muted">
        Seen from
        <input type="date" className={FIELD} value={filter.from?.slice(0, 10) ?? ''} onChange={(e) => set({ from: toIso(e.target.value, false) })} />
      </label>
      <label className="flex items-center gap-1.5 text-xs text-muted">
        to
        <input type="date" className={FIELD} value={filter.to?.slice(0, 10) ?? ''} onChange={(e) => set({ to: toIso(e.target.value, true) })} />
      </label>
      {active && <button type="button" onClick={() => onChange({})} className="h-8 rounded-lg border border-line2 px-2 text-xs text-muted hover:text-fg">Clear filters</button>}
      <span className="ml-auto pr-1 text-xs text-faint">{active ? `${shown} of ${total} connections shown` : `${total} connections`}</span>
    </div>
  );
}
