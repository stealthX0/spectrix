import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { Badge, Empty, fmtDate } from '../../components/ui';
import { useStored } from '../../lib/storage';
import {
  GRAPH_SAVE_ENABLED_KEY, browserGraphStore, clearInvestigations, deleteInvestigation, listInvestigations, loadInvestigation, sharedIndex,
  type InvestigationSummary,
} from '../../lib/graphStore';
import { sharedEntities } from '../../../shared/graph/query';
import type { Graph, Investigation } from '../../../shared/graph/types';

const small = 'rounded-md border border-line2 px-2 py-1 text-xs text-muted hover:text-fg focus-visible:outline focus-visible:outline-2 focus-visible:outline-teal';

/* The list is the one place that reads the store, so it also publishes what the canvas and the sidebar need to mark
 * indicators that other saved investigations contain. */
interface SharedState { currentId: string | null; index: Record<string, string[]>; titles: Record<string, string>; open: (id: string) => void }
const NOTHING_SHARED: SharedState = { currentId: null, index: {}, titles: {}, open: () => {} };
let sharedState = NOTHING_SHARED;
const listeners = new Set<() => void>();
const publish = (next: SharedState) => {
  sharedState = next;
  for (const l of listeners) l();
};
const subscribe = (l: () => void) => {
  listeners.add(l);
  return () => { listeners.delete(l); };
};

/**
 * Indicators of `graph` that other investigations saved on this device also contain.
 * `byEntity` maps an entity id to those investigations' ids, `titles` names them and `open` shows one.
 */
export function useSharedIndicators(graph: Graph) {
  const state = useSyncExternalStore(subscribe, () => sharedState, () => NOTHING_SHARED);
  const byEntity = useMemo(() => sharedEntities(state.currentId ?? '', graph, state.index), [state, graph]);
  return { byEntity, titles: state.titles, open: state.open };
}

/**
 * The investigations saved on this device, with the switch that turns saving on or off.
 * `version` changes whenever something was saved, so the list reloads.
 */
export function InvestigationList({ version, currentId, onOpen }: { version: number; currentId: string | null; onOpen: (inv: Investigation) => void }) {
  const [enabled, setEnabled] = useStored<boolean>(GRAPH_SAVE_ENABLED_KEY, true);
  const [rows, setRows] = useState<InvestigationSummary[]>([]);
  const [note, setNote] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);

  const [index, setIndex] = useState<Record<string, string[]>>({});

  const read = () => Promise.all([listInvestigations(browserGraphStore), sharedIndex(browserGraphStore)]);
  const reload = async () => {
    const [list, idx] = await read();
    setRows(list);
    setIndex(idx);
  };
  useEffect(() => {
    let live = true;
    void read().then(([list, idx]) => {
      if (!live) return;
      setRows(list);
      setIndex(idx);
    });
    return () => { live = false; };
  }, [version]);

  const open = async (id: string) => {
    const saved = await loadInvestigation(id, browserGraphStore);
    if (saved) {
      setNote(null);
      onOpen(saved);
    } else {
      setNote('That investigation could not be read from this device.');
      await reload();
    }
  };
  const openRef = useRef(open);
  openRef.current = open;
  useEffect(() => {
    publish({ currentId, index, titles: Object.fromEntries(rows.map((r) => [r.id, r.title])), open: (id) => void openRef.current(id) });
  }, [currentId, index, rows]);
  useEffect(() => () => publish(NOTHING_SHARED), []);
  /** Saved investigations that have at least one entity in common with the one on screen. */
  const linked = useMemo(() => new Set(Object.values(index).filter((ids) => currentId !== null && ids.includes(currentId)).flat()), [index, currentId]);

  const remove = async (id: string) => {
    setNote((await deleteInvestigation(id, browserGraphStore)) ? null : 'That investigation could not be deleted.');
    await reload();
  };
  const clearAll = async () => {
    setConfirmClear(false);
    setNote((await clearInvestigations(browserGraphStore)) ? 'All saved investigations were removed from this device.' : 'The saved investigations could not be cleared.');
    await reload();
  };

  return (
    <details className="mb-5 rounded-xl border border-line bg-panel/60">
      <summary className="cursor-pointer list-none px-4 py-2.5 text-sm font-medium focus-visible:outline focus-visible:outline-2 focus-visible:outline-teal">
        Saved investigations <span className="text-xs font-normal text-muted">({rows.length} on this device{enabled ? '' : ', saving is off'})</span>
      </summary>
      <div className="space-y-3 border-t border-line p-4">
        <label className="flex cursor-pointer items-start gap-2 text-sm">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} className="mt-1 accent-teal" />
          <span>Save investigations on this device
            <span className="block text-xs text-faint">Stores the graph (entities, connections, evidence) and the list of sources queried in this browser, after each lookup. A pasted message, raw headers and file contents are never stored, and nothing is sent anywhere. Switching this off stops new saves; it does not delete what is already saved.</span>
          </span>
        </label>
        {rows.length === 0 ? <Empty>No saved investigations yet.</Empty> : (
          <ul className="space-y-2">
            {rows.map((r) => (
              <li key={r.id} className="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-bg2/60 p-3 text-sm">
                <Badge tone="accent">{r.seed.kind}</Badge>
                <span className="min-w-0 flex-1 truncate font-mono text-xs" title={r.title}>{r.title}</span>
                {r.id === currentId && <Badge tone="info">open</Badge>}
                {r.id !== currentId && linked.has(r.id) && <Badge tone="warn" title="Has at least one indicator in common with the open investigation">shared indicators</Badge>}
                <span className="text-xs text-muted">{r.entityCount} {r.entityCount === 1 ? 'entity' : 'entities'} · {r.edgeCount} {r.edgeCount === 1 ? 'connection' : 'connections'}</span>
                <span className="font-mono text-xs text-muted">{fmtDate(r.updatedAt)}</span>
                <button type="button" className={small} disabled={r.id === currentId} onClick={() => void open(r.id)}>Open</button>
                <button type="button" className={small} onClick={() => void remove(r.id)}>Delete</button>
              </li>
            ))}
          </ul>
        )}
        <div className="flex flex-wrap items-center gap-3">
          {rows.length > 0 && !confirmClear && <button type="button" className={small} onClick={() => setConfirmClear(true)}>Clear all</button>}
          {confirmClear && (
            <>
              <span className="text-xs text-amber">Delete all {rows.length} saved investigations from this device?</span>
              <button type="button" className={small} onClick={() => void clearAll()}>Delete all</button>
              <button type="button" className={small} onClick={() => setConfirmClear(false)}>Cancel</button>
            </>
          )}
          <span role="status" aria-live="polite" className="text-xs text-muted">{note}</span>
        </div>
      </div>
    </details>
  );
}
