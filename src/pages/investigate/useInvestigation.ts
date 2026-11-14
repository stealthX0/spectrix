import { useCallback, useRef, useState } from 'react';
import { api } from '../../lib/api';
import { browserGraphStore, saveInvestigation } from '../../lib/graphStore';
import { makeEntity, makeStep } from '../../../shared/graph/ids';
import { mergeDelta } from '../../../shared/graph/merge';
import { normalize } from '../../../shared/graph/normalize';
import { detectSeed, messagePlan, planFor } from '../../../shared/graph/plan';
import { SRC } from '../../../shared/graph/sources';
import { emptyGraph, GRAPH_LIMITS } from '../../../shared/graph/types';
import type { AttrValue, EntityType, Graph, GraphStep, Investigation, SeedKind } from '../../../shared/graph/types';
import { runSteps, type RunnerDeps } from './runner';

export interface Seed { kind: SeedKind; value: string }
export interface ExpandOptions { allowActive?: boolean; deep?: boolean }

const DEPS: RunnerDeps = {
  api: (path, opts) => api<unknown>(path, opts),
  normalize,
  now: () => Date.now(),
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
};

/** Newest result per step id, oldest first, capped. */
function appendSteps(log: GraphStep[], added: GraphStep[]): GraphStep[] {
  if (added.length === 0) return log;
  const ids = new Set(added.map((s) => s.id));
  return [...log.filter((s) => !ids.has(s.id)), ...added].slice(-GRAPH_LIMITS.maxSteps);
}

const newInvestigationId = (now: number): string => `g-${now.toString(36)}-${Math.random().toString(36).slice(2, 8)}`;

/** What identifies the investigation on screen in the store. `title` and `notes` are set when a saved one is opened. */
interface Meta { id: string; createdAt: string; title: string | null; notes: string }
const newMeta = (): Meta => {
  const now = Date.now();
  return { id: newInvestigationId(now), createdAt: new Date(now).toISOString(), title: null, notes: '' };
};

/**
 * State for one investigation: a seed, the graph grown from it and the log of every source that was tried.
 * Runs are queued one after another so each starts from the graph the previous one produced, and the investigation is
 * saved on this device after each run (unless saving is switched off).
 */
export function useInvestigation() {
  const [seed, setSeed] = useState<Seed | null>(null);
  const [graph, setGraph] = useState<Graph>(emptyGraph);
  const [steps, setSteps] = useState<GraphStep[]>([]);
  const [busy, setBusy] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [id, setId] = useState<string | null>(null);
  /** Bumped after every save so the list of saved investigations can refresh. */
  const [savedVersion, setSavedVersion] = useState(0);

  const graphRef = useRef<Graph>(graph);
  const stepsRef = useRef<GraphStep[]>(steps);
  const seedRef = useRef<Seed | null>(null);
  const meta = useRef<Meta>(newMeta());
  const tail = useRef<Promise<void>>(Promise.resolve());
  /** Bumped on every new seed so results of an abandoned investigation are dropped. */
  const generation = useRef(0);

  const putSeed = (next: Seed | null) => {
    seedRef.current = next;
    setSeed(next);
  };
  const logSteps = (added: GraphStep[]) => {
    stepsRef.current = appendSteps(stepsRef.current, added);
    setSteps(stepsRef.current);
  };
  const commit = (g: Graph, added: GraphStep[]) => {
    graphRef.current = g;
    setGraph(g);
    logSteps(added);
  };

  /** The investigation as it would be saved or exported; null while there is nothing to keep. */
  const snapshot = useCallback((): Investigation | null => {
    const s = seedRef.current;
    // A message seed has no value until its digest is known, and the pasted text is never used in its place.
    if (!s || !s.value || Object.keys(graphRef.current.entities).length === 0) return null;
    const m = meta.current;
    const subject = s.kind === 'message' ? Object.values(graphRef.current.entities).find((e) => e.type === 'message')?.label : undefined;
    const title = m.title ?? (subject && subject !== s.value ? subject : s.value).slice(0, 200);
    return { schemaVersion: 1, id: m.id, title, seed: { kind: s.kind, value: s.value }, createdAt: m.createdAt, updatedAt: new Date().toISOString(), graph: graphRef.current, steps: stepsRef.current, notes: m.notes };
  }, []);

  const save = async () => {
    const current = snapshot();
    if (current && await saveInvestigation(current, { store: browserGraphStore })) setSavedVersion((v) => v + 1);
  };

  const enqueue = (key: string, run: (g: Graph) => Promise<{ graph: Graph; steps: GraphStep[] }>, after?: (g: Graph) => void): Promise<void> => {
    const mine = generation.current;
    setBusy((b) => [...b, key]);
    tail.current = tail.current.then(async () => {
      if (generation.current !== mine) return;
      try {
        const r = await run(graphRef.current);
        if (generation.current !== mine) return;
        commit(r.graph, r.steps);
        after?.(r.graph);
        await save();
      } catch (e) {
        if (generation.current === mine) setError(e instanceof Error ? e.message : 'The lookup failed.');
      } finally {
        if (generation.current === mine) setBusy((b) => { const i = b.indexOf(key); return i < 0 ? b : [...b.slice(0, i), ...b.slice(i + 1)]; });
      }
    });
    return tail.current;
  };

  const expand = useCallback((entityId: string, opts: ExpandOptions = {}): Promise<void> => {
    const entity = graphRef.current.entities[entityId];
    if (!entity) return Promise.resolve();
    const now = Date.now();
    const plan = planFor(entity, { now, ...opts });
    if (plan.length === 0) {
      // Nothing to run is still an answer the analyst should see.
      const everything = planFor({ ...entity, expanded: {} }, { now, allowActive: true, deep: true });
      const gated = planFor(entity, { now, allowActive: true, deep: true });
      const detail = everything.length === 0 ? 'No source is available for this kind of entity yet.'
        : gated.length === 0 ? 'Every source for this entity was checked in the last 24 hours.'
        : 'Only active or deep checks are left for this entity. They run only when you allow them.';
      logSteps([makeStep({ id: `expand:${entityId}`, label: 'Expand', source: SRC.spectrix, status: 'not_applicable', detail, entityId, at: new Date(now).toISOString() })]);
      return Promise.resolve();
    }
    return enqueue(entityId, (g) => runSteps(g, entityId, plan, DEPS));
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const begin = () => {
    generation.current++;
    tail.current = Promise.resolve();
    graphRef.current = emptyGraph();
    setGraph(graphRef.current);
    stepsRef.current = [];
    setSteps([]);
    setBusy([]);
    setError(null);
    meta.current = newMeta();
    setId(meta.current.id);
  };

  const reset = useCallback(() => {
    begin();
    putSeed(null);
    setId(null);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  /** Shows a saved or imported investigation. Nothing is queried; expanding continues from where it was left. */
  const open = useCallback((saved: Investigation) => {
    begin();
    meta.current = { id: saved.id, createdAt: saved.createdAt, title: saved.title, notes: saved.notes };
    setId(saved.id);
    putSeed({ kind: saved.seed.kind, value: saved.seed.value });
    stepsRef.current = saved.steps.slice(-GRAPH_LIMITS.maxSteps);
    setSteps(stepsRef.current);
    graphRef.current = saved.graph;
    setGraph(saved.graph);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const seedEntity = (kind: SeedKind, type: EntityType, value: string, attrs: Record<string, AttrValue> = {}): boolean => {
    const entity = makeEntity(type, value, { attrs });
    if (!entity) {
      putSeed(null);
      setId(null);
      setError('That value is not something Spectrix can investigate.');
      return false;
    }
    putSeed({ kind, value: entity.value });
    commit(mergeDelta(emptyGraph(), { entities: [entity], edges: [], steps: [] }, Date.now()).graph, []);
    void expand(entity.id);
    return true;
  };

  /** Starts a new investigation from pasted text. Returns false when the text is not a usable seed. */
  const start = useCallback((raw: string): boolean => {
    begin();
    const found = detectSeed(raw);
    if (!found) {
      putSeed(null);
      setId(null);
      setError('Paste an IP address, domain, URL, file hash, e-mail address, AS number or the headers of a message.');
      return false;
    }
    if (found.kind === 'message') {
      // The pasted text goes to the parser once and is never kept: the seed is the digest of the message entity.
      putSeed({ kind: 'message', value: '' });
      void enqueue('seed', (g) => runSteps(g, null, [messagePlan({ headers: found.value })], DEPS), (g) => {
        const message = Object.values(g.entities).find((e) => e.type === 'message');
        if (message) putSeed({ kind: 'message', value: message.value });
      });
      return true;
    }
    return seedEntity(found.kind, found.kind as EntityType, found.value);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  /** Starts from a file that was hashed in the browser. Only the hash, name and size are kept. */
  const startFile = useCallback((sha256: string, name: string, size: number): boolean => {
    begin();
    return seedEntity('file', 'hash', sha256, { name, size });
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  return { seed, graph, steps, busy, error, id, savedVersion, start, startFile, expand, reset, open, snapshot };
}
export type InvestigationApi = ReturnType<typeof useInvestigation>;
