import { Badge, CopyButton, Spinner, fmtDate, type Tone } from '../../components/ui';
import { Icon } from '../../components/icons';
import { confidenceLevel } from '../../../shared/graph/confidence';
import { trustedEvidenceLink } from '../../../shared/graph/links';
import { defangText } from '../../../shared/phishing/report';
import { planFor } from '../../../shared/graph/plan';
import { shortestPath } from '../../../shared/graph/query';
import type { Edge, Entity, Evidence, Graph } from '../../../shared/graph/types';
import { FAMILY, TYPE_STYLE } from './GraphCanvas';
import type { SavedIndex } from './InvestigationList';

const LEVEL_TONE: Record<ReturnType<typeof confidenceLevel>, Tone> = { high: 'good', medium: 'warn', low: 'neutral' };
const BTN = 'inline-flex h-7 items-center gap-1.5 rounded-md border border-line2 px-2 text-xs text-muted transition hover:border-teal/50 hover:text-teal';
const HEAD = 'mb-1.5 text-[10px] font-semibold uppercase tracking-[.12em] text-faint';

/** Which kinds of expand have something left to run for an entity. */
export function expandOptions(entity: Entity, now: number) {
  const passive = planFor(entity, { now }).length;
  const active = planFor(entity, { now, allowActive: true }).length - passive;
  const deep = planFor(entity, { now, deep: true }).length - passive;
  const ever = planFor({ ...entity, expanded: {} }, { now, allowActive: true, deep: true }).length;
  return { passive: passive > 0, active: active > 0, deep: deep > 0, upToDate: ever > 0 && passive + active + deep === 0, none: ever === 0 };
}

function EvidenceItem({ ev }: { ev: Evidence }) {
  const link = trustedEvidenceLink(ev.link);
  const untrusted = !link && ev.link ? defangText(ev.link.slice(0, 300)) : null;
  const seen = ev.firstSeen || ev.lastSeen
    ? `seen ${[ev.firstSeen, ev.lastSeen].filter((d, i, a) => d && a.indexOf(d) === i).map((d) => fmtDate(d)).join(' to ')}`
    : `collected ${fmtDate(ev.collectedAt)}`;
  return (
    <li className="text-[11px] text-muted">
      <span className="text-fg">{ev.source}</span> · {ev.basis} · {ev.reliability} reliability · {seen}
      {ev.detail && <span className="break-words"> · {ev.detail}</span>}
      {link && <> · <a href={link} target="_blank" rel="noopener noreferrer" className="text-teal hover:underline">source <Icon name="ext" size={10} className="inline" /></a></>}
      {untrusted && <span className="break-all" title="Not a link: this address is not on a host Spectrix builds links to"> · reference: <span className="font-mono">{untrusted}</span></span>}
    </li>
  );
}

function EdgeItem({ edge, graph, self, onSelect }: { edge: Edge; graph: Graph; self?: string; onSelect: (id: string) => void }) {
  const name = (id: string) => graph.entities[id]?.label ?? id;
  const level = confidenceLevel(edge.confidence);
  const end = (id: string) => (id === self
    ? <span className="text-faint">this</span>
    : <button type="button" onClick={() => onSelect(id)} className="break-all text-left font-mono text-teal hover:underline">{name(id)}</button>);
  return (
    <li className="rounded-lg border border-line p-2">
      <p className="flex flex-wrap items-center gap-x-1.5 gap-y-1 text-xs">
        {end(edge.from)} <span className="whitespace-nowrap text-muted">{edge.relation.replace(/_/g, ' ')} →</span> {end(edge.to)}
        <Badge tone={LEVEL_TONE[level]}>{level} · {edge.confidence.toFixed(2)}</Badge>
      </p>
      <ul className="mt-1 space-y-0.5">{edge.evidence.map((ev) => <EvidenceItem key={`${ev.source}|${ev.basis}`} ev={ev} />)}</ul>
    </li>
  );
}

function EntityDetail({ entity, graph, running, elsewhere, saved, onSelect, onExpand, onActive }: {
  entity: Entity; graph: Graph; running: boolean; elsewhere: string[]; saved: SavedIndex; onSelect: (id: string) => void;
  onExpand: (id: string, opts?: { deep?: boolean }) => void; onActive: (id: string) => void;
}) {
  const style = TYPE_STYLE[entity.type];
  const edges = Object.values(graph.edges).filter((e) => e.from === entity.id || e.to === entity.id);
  const sources = [...new Set(edges.flatMap((e) => e.evidence.map((ev) => ev.source)))];
  const attrs = Object.entries(entity.attrs).filter(([, v]) => v !== null && v !== '');
  const options = expandOptions(entity, Date.now());
  const expanded = Object.entries(entity.expanded);
  return (
    <div className="space-y-4">
      <div>
        <p className="flex items-center gap-2">
          <span className="grid h-5 min-w-5 place-items-center rounded px-1 text-[10px] font-bold text-white" style={{ background: FAMILY[style.family].color }}>{style.glyph}</span>
          <span className="text-xs text-muted">{style.label}</span>
        </p>
        <p className="mt-1 break-all font-mono text-sm">{entity.label}</p>
        {entity.label !== entity.value && <p className="break-all font-mono text-[11px] text-faint">{entity.value}</p>}
        <div className="mt-1.5"><CopyButton text={entity.value} /></div>
      </div>

      <div>
        <p className={HEAD}>Expand</p>
        <div className="flex flex-wrap items-center gap-1.5">
          {running && <Spinner label="Running" />}
          {!running && options.passive && <button type="button" className={BTN} onClick={() => onExpand(entity.id)}><Icon name="bolt" size={12} /> Expand</button>}
          {!running && options.active && <button type="button" className={BTN} onClick={() => onActive(entity.id)}><Icon name="warn" size={12} /> Active check</button>}
          {!running && options.deep && <button type="button" className={BTN} title="Uses sources with a small daily quota" onClick={() => onExpand(entity.id, { deep: true })}><Icon name="search" size={12} /> Deep pivot</button>}
          {!running && options.upToDate && <span className="text-xs text-faint">Every source was checked in the last 24 hours.</span>}
          {!running && options.none && <span className="text-xs text-faint">No source is available for this kind of entity yet.</span>}
        </div>
        {expanded.length > 0 && <p className="mt-1.5 text-[11px] text-faint">Last expanded: {expanded.map(([source, at]) => `${source} ${fmtDate(at)}`).join(' · ')}</p>}
      </div>

      {elsewhere.length > 0 && (
        <div>
          <p className={HEAD}>Also in {elsewhere.length} other saved {elsewhere.length === 1 ? 'investigation' : 'investigations'}</p>
          <ul className="space-y-1">
            {elsewhere.map((id) => (
              <li key={id}>
                <button type="button" onClick={() => saved.open(id)} title="Open this investigation" className="break-all text-left font-mono text-xs text-teal hover:underline">{saved.titles[id] ?? id}</button>
              </li>
            ))}
          </ul>
          <p className="mt-1 text-[11px] text-faint">Opening one replaces the graph on screen.</p>
        </div>
      )}

      {attrs.length > 0 && (
        <div>
          <p className={HEAD}>Attributes</p>
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
            {attrs.map(([k, v]) => [<dt key={`${k}-k`} className="text-muted">{k}</dt>, <dd key={`${k}-v`} className="break-all font-mono">{String(v)}</dd>])}
          </dl>
        </div>
      )}
      {entity.tags.length > 0 && (
        <div>
          <p className={HEAD}>Tags</p>
          <div className="flex flex-wrap gap-1">{entity.tags.map((t) => <Badge key={t} tone={t.startsWith('threat:') ? 'bad' : 'neutral'}>{t}</Badge>)}</div>
        </div>
      )}
      {sources.length > 0 && (
        <div>
          <p className={HEAD}>Sources</p>
          <p className="text-xs text-muted">{sources.join(', ')}</p>
        </div>
      )}
      <div>
        <p className={HEAD}>Connections and evidence ({edges.length})</p>
        {edges.length === 0 ? <p className="text-xs text-faint">No connections yet.</p> : (
          <ul className="space-y-1.5">{edges.map((e) => <EdgeItem key={e.id} edge={e} graph={graph} self={entity.id} onSelect={onSelect} />)}</ul>
        )}
      </div>
    </div>
  );
}

function WhyConnected({ a, b, path, graph, onSelect }: { a: Entity; b: Entity; path: Edge[] | null; graph: Graph; onSelect: (id: string) => void }) {
  return (
    <div className="space-y-3">
      <div>
        <p className={HEAD}>Why connected</p>
        <p className="break-all font-mono text-xs">{a.label}</p>
        <p className="text-[11px] text-faint">and</p>
        <p className="break-all font-mono text-xs">{b.label}</p>
      </div>
      {path === null ? (
        <p className="text-xs text-muted">No chain of connections links these two in this graph. Expanding either one may reveal a link.</p>
      ) : (
        <>
          <p className="text-xs text-muted">Shortest chain: {path.length} {path.length === 1 ? 'connection' : 'connections'}, highlighted in the graph. A chain is only as strong as its weakest link.</p>
          <ol className="space-y-1.5">{path.map((e) => <EdgeItem key={e.id} edge={e} graph={graph} onSelect={onSelect} />)}</ol>
        </>
      )}
    </div>
  );
}

/** Details for the selection: one entity, or the shortest chain between two. `graph` is the whole graph, not the filtered view. */
export function EntitySidebar({ graph, selected, busy, shared, saved, onSelect, onExpand, onActive }: {
  graph: Graph; selected: string[]; busy: string[]; onSelect: (id: string) => void;
  /** entity id → other saved investigations that contain it, and what is needed to name and open them. */
  shared: Record<string, string[]>; saved: SavedIndex;
  onExpand: (id: string, opts?: { deep?: boolean }) => void; onActive: (id: string) => void;
}) {
  const picked = selected.map((id) => graph.entities[id]).filter((e): e is Entity => !!e);
  return (
    <aside aria-label="Selection details" className="max-h-[600px] overflow-y-auto rounded-xl border border-line bg-panel/90 p-3">
      {picked.length === 0 && <p className="text-sm text-faint">Click a node to see its attributes, sources and evidence. Shift-click a second node to see why the two are connected.</p>}
      {picked.length === 1 && <EntityDetail entity={picked[0]} graph={graph} running={busy.includes(picked[0].id)} elsewhere={shared[picked[0].id] ?? []} saved={saved} onSelect={onSelect} onExpand={onExpand} onActive={onActive} />}
      {picked.length >= 2 && <WhyConnected a={picked[0]} b={picked[1]} path={shortestPath(graph, picked[0].id, picked[1].id)} graph={graph} onSelect={onSelect} />}
    </aside>
  );
}
