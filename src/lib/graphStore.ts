/**
 * Saved investigations. They live in this browser's IndexedDB and nowhere else: an Investigation holds entities,
 * connections with evidence and the step log, never an e-mail body, raw headers or file bytes.
 *
 * Next to the investigations the store keeps an index from entity id to the investigations that contain it, which is
 * what "shared indicators" reads. Components go through the wrappers at the bottom, which never throw into the UI.
 */
import { browserStore, type HistoryStore } from './phishingHistory';
import { parseStoredGraph } from '../../shared/graph/export';
import type { Investigation } from '../../shared/graph/types';

export interface InvestigationSummary { id: string; title: string; seed: Investigation['seed']; updatedAt: string; entityCount: number; edgeCount: number }

export interface GraphStore {
  /** Newest `updatedAt` first. */
  list(): Promise<InvestigationSummary[]>;
  get(id: string): Promise<Investigation | null>;
  put(inv: Investigation): Promise<void>;
  delete(id: string): Promise<void>;
  clear(): Promise<void>;
  /** Ids of the investigations that contain the entity, in the order they were first saved. */
  investigationsFor(entityId: string): Promise<string[]>;
  /** entity id → investigation ids */
  entityIndex(): Promise<Record<string, string[]>>;
}

const summarize = (inv: Investigation): InvestigationSummary => ({
  id: inv.id, title: inv.title, seed: { kind: inv.seed.kind, value: inv.seed.value }, updatedAt: inv.updatedAt,
  entityCount: Object.keys(inv.graph.entities).length, edgeCount: Object.keys(inv.graph.edges).length,
});
const newestFirst = (a: InvestigationSummary, b: InvestigationSummary): number => (a.updatedAt < b.updatedAt ? 1 : a.updatedAt > b.updatedAt ? -1 : 0);
/** Summaries of the records that can be read, newest first: one damaged record is skipped, not allowed to empty the list. */
const summarizeAll = (records: { inv: Investigation }[]): InvestigationSummary[] => records.flatMap((r) => {
  try {
    return [summarize(r.inv)];
  } catch {
    return [];
  }
}).sort(newestFirst);

/** A new, unique-enough investigation id. */
export const newInvestigationId = (now: number): string => `g-${now.toString(36)}-${Math.random().toString(36).slice(2, 8)}`;

/** One investigation in an index row. `seq` is when the investigation was first saved, and orders the row. */
interface IndexRef { id: string; seq: number }
const withRef = (row: IndexRef[], ref: IndexRef): IndexRef[] => [...row.filter((r) => r.id !== ref.id), ref].sort((a, b) => a.seq - b.seq);

/* ------------------------------------------------------------------ memory */

export function memoryGraphStore(): GraphStore {
  const saved = new Map<string, { seq: number; inv: Investigation }>();
  const index = new Map<string, IndexRef[]>();
  let nextSeq = 1;

  const unindex = (id: string, entityIds: string[]) => {
    for (const entityId of entityIds) {
      const row = (index.get(entityId) ?? []).filter((r) => r.id !== id);
      if (row.length) index.set(entityId, row);
      else index.delete(entityId);
    }
  };

  return {
    async list() {
      return summarizeAll([...saved.values()]);
    },
    async get(id) {
      const rec = saved.get(id);
      return rec ? structuredClone(rec.inv) : null;
    },
    async put(inv) {
      const copy = structuredClone(inv);
      const old = saved.get(copy.id);
      const seq = old?.seq ?? nextSeq++;
      if (old) unindex(copy.id, Object.keys(old.inv.graph.entities));
      saved.set(copy.id, { seq, inv: copy });
      for (const entityId of Object.keys(copy.graph.entities)) index.set(entityId, withRef(index.get(entityId) ?? [], { id: copy.id, seq }));
    },
    async delete(id) {
      const old = saved.get(id);
      if (!old) return;
      unindex(id, Object.keys(old.inv.graph.entities));
      saved.delete(id);
    },
    async clear() {
      saved.clear();
      index.clear();
    },
    async investigationsFor(entityId) {
      return (index.get(entityId) ?? []).map((r) => r.id);
    },
    async entityIndex() {
      return Object.fromEntries([...index].map(([entityId, row]) => [entityId, row.map((r) => r.id)]));
    },
  };
}

/* --------------------------------------------------------------- IndexedDB */

const DB_NAME = 'spectrix-graph';
const INVESTIGATIONS = 'investigations';
const ENTITY_INDEX = 'entityIndex';
const BOTH = [INVESTIGATIONS, ENTITY_INDEX];

interface StoredRecord { id: string; seq: number; inv: Investigation }

const request = <T,>(req: IDBRequest<T>): Promise<T> => new Promise((resolve, reject) => {
  req.onsuccess = () => resolve(req.result);
  req.onerror = () => reject(req.error ?? new Error('IndexedDB request failed'));
});

export function indexedDbGraphStore(): GraphStore {
  let opening: Promise<IDBDatabase> | null = null;

  const open = (): Promise<IDBDatabase> => {
    opening ??= new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(INVESTIGATIONS)) db.createObjectStore(INVESTIGATIONS, { keyPath: 'id' }).createIndex('seq', 'seq');
        if (!db.objectStoreNames.contains(ENTITY_INDEX)) db.createObjectStore(ENTITY_INDEX);
      };
      req.onsuccess = () => {
        // Another tab upgrading or deleting the database must not be blocked by this one.
        req.result.onversionchange = () => { req.result.close(); opening = null; };
        resolve(req.result);
      };
      req.onerror = () => reject(req.error ?? new Error('IndexedDB is unavailable'));
      req.onblocked = () => reject(new Error('IndexedDB is blocked'));
    });
    // A failed open is not remembered, so a later call can try again.
    opening.catch(() => { opening = null; });
    return opening;
  };

  /** Runs `work` in one transaction and resolves with its result once the transaction has committed. */
  const run = async <T,>(stores: string[], mode: IDBTransactionMode, work: (tx: IDBTransaction) => Promise<T>): Promise<T> => {
    const db = await open();
    const tx = db.transaction(stores, mode);
    const done = new Promise<void>((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('IndexedDB transaction failed'));
      tx.onabort = () => reject(tx.error ?? new Error('IndexedDB transaction aborted'));
    });
    try {
      const result = await work(tx);
      await done;
      return result;
    } catch (e) {
      done.catch(() => {});
      try { tx.abort(); } catch { /* already finished */ }
      throw e;
    }
  };

  const unindex = async (rows: IDBObjectStore, id: string, entityIds: string[]) => {
    for (const entityId of entityIds) {
      const row = ((await request<IndexRef[] | undefined>(rows.get(entityId))) ?? []).filter((r) => r.id !== id);
      if (row.length) rows.put(row, entityId);
      else rows.delete(entityId);
    }
  };

  return {
    list: () => run([INVESTIGATIONS], 'readonly', async (tx) => {
      const records = await request<StoredRecord[]>(tx.objectStore(INVESTIGATIONS).getAll());
      return summarizeAll(records);
    }),
    get: (id) => run([INVESTIGATIONS], 'readonly', async (tx) => {
      const rec = await request<StoredRecord | undefined>(tx.objectStore(INVESTIGATIONS).get(id));
      return rec ? rec.inv : null;
    }),
    put: (inv) => run(BOTH, 'readwrite', async (tx) => {
      const records = tx.objectStore(INVESTIGATIONS);
      const rows = tx.objectStore(ENTITY_INDEX);
      const old = await request<StoredRecord | undefined>(records.get(inv.id));
      let seq = old?.seq;
      if (seq === undefined) {
        const last = await request<IDBCursorWithValue | null>(records.index('seq').openCursor(null, 'prev'));
        seq = last ? (last.value as StoredRecord).seq + 1 : 1;
      }
      const now = new Set(Object.keys(inv.graph.entities));
      const before = new Set(old ? Object.keys(old.inv.graph.entities) : []);
      await unindex(rows, inv.id, [...before].filter((entityId) => !now.has(entityId)));
      for (const entityId of now) {
        if (before.has(entityId)) continue;
        rows.put(withRef((await request<IndexRef[] | undefined>(rows.get(entityId))) ?? [], { id: inv.id, seq }), entityId);
      }
      records.put({ id: inv.id, seq, inv } satisfies StoredRecord);
    }),
    delete: (id) => run(BOTH, 'readwrite', async (tx) => {
      const records = tx.objectStore(INVESTIGATIONS);
      const old = await request<StoredRecord | undefined>(records.get(id));
      if (!old) return;
      await unindex(tx.objectStore(ENTITY_INDEX), id, Object.keys(old.inv.graph.entities));
      records.delete(id);
    }),
    clear: () => run(BOTH, 'readwrite', async (tx) => {
      tx.objectStore(INVESTIGATIONS).clear();
      tx.objectStore(ENTITY_INDEX).clear();
    }),
    investigationsFor: (entityId) => run([ENTITY_INDEX], 'readonly', async (tx) => {
      const row = await request<IndexRef[] | undefined>(tx.objectStore(ENTITY_INDEX).get(entityId));
      return (row ?? []).map((r) => r.id);
    }),
    entityIndex: () => run([ENTITY_INDEX], 'readonly', async (tx) => {
      const rows = tx.objectStore(ENTITY_INDEX);
      const [keys, values] = await Promise.all([request(rows.getAllKeys()), request<IndexRef[][]>(rows.getAll())]);
      return Object.fromEntries(keys.map((key, i) => [String(key), values[i].map((r) => r.id)]));
    }),
  };
}

/** The store the app uses. The database is opened on first use, not on import. */
export const browserGraphStore: GraphStore = indexedDbGraphStore();

/* ---------------------------------------------------------------- wrappers */

export const GRAPH_SAVE_ENABLED_KEY = 'spectrix.graph.save.enabled';
/**
 * Saving is off until the analyst switches it on in this browser: the store is not encrypted and a web page cannot tell
 * whether a computer is shared. The choice is remembered per browser. With saving off the graph still works in memory.
 */
export const GRAPH_SAVE_ENABLED_DEFAULT = false;

/** False when saving is switched off or the store failed; nothing is written in either case. */
export async function saveInvestigation(inv: Investigation, opts: { store: GraphStore; flags?: HistoryStore }): Promise<boolean> {
  try {
    if ((opts.flags ?? browserStore).read<boolean>(GRAPH_SAVE_ENABLED_KEY, GRAPH_SAVE_ENABLED_DEFAULT) !== true) return false;
    await opts.store.put(inv);
    return true;
  } catch {
    return false;
  }
}

/**
 * A stored record is re-validated and re-cleaned on the way out, like an imported file: one that is damaged, was edited
 * by hand or was written by another version comes back with its bad parts dropped, or as null, never as it was stored.
 */
export async function loadInvestigation(id: string, store: GraphStore): Promise<Investigation | null> {
  try {
    return parseStoredGraph(await store.get(id));
  } catch {
    return null;
  }
}

export async function listInvestigations(store: GraphStore): Promise<InvestigationSummary[]> {
  try {
    return await store.list();
  } catch {
    return [];
  }
}

export async function deleteInvestigation(id: string, store: GraphStore): Promise<boolean> {
  try {
    await store.delete(id);
    return true;
  } catch {
    return false;
  }
}

export async function clearInvestigations(store: GraphStore): Promise<boolean> {
  try {
    await store.clear();
    return true;
  } catch {
    return false;
  }
}

/** entity id → the investigations that contain it. `{}` when the store cannot be read. */
export async function sharedIndex(store: GraphStore): Promise<Record<string, string[]>> {
  try {
    return await store.entityIndex();
  } catch {
    return {};
  }
}

/* ---------------------------------------------------------------- hand-off */

/** An investigation built on another page and about to be opened at `/investigate/<id>`. Memory only: gone on reload. */
let handedOff: Investigation | null = null;

/** Keeps `inv` for the Investigate page to pick up, so it opens even when saving is off or the store is unavailable. */
export function handOffInvestigation(inv: Investigation): void {
  handedOff = inv;
}

/** The investigation handed off under this id, once; null when there is none. */
export function takeHandedOff(id: string): Investigation | null {
  if (handedOff?.id !== id) return null;
  const inv = handedOff;
  handedOff = null;
  return inv;
}
