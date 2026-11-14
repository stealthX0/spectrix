import { useCallback, useRef, useState } from 'react';
import { api } from '../../lib/api';
import { makeEntity, makeStep } from '../../../shared/graph/ids';
import { mergeDelta } from '../../../shared/graph/merge';
import { normalize } from '../../../shared/graph/normalize';
import { detectSeed, messagePlan, planFor } from '../../../shared/graph/plan';
import { SRC } from '../../../shared/graph/sources';
import { emptyGraph, GRAPH_LIMITS } from '../../../shared/graph/types';
import type { AttrValue, EntityType, Graph, GraphStep, SeedKind } from '../../../shared/graph/types';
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

/**
 * State for one investigation: a seed, the graph grown from it and the log of every source that was tried.
 * Runs are queued one after another so each starts from the graph the previous one produced.
 */
export function useInvestigation() {
  const [seed, setSeed] = useState<Seed | null>(null);
  const [graph, setGraph] = useState<Graph>(emptyGraph);
  const [steps, setSteps] = useState<GraphStep[]>([]);
  const [busy, setBusy] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);

  const graphRef = useRef<Graph>(graph);
  const tail = useRef<Promise<void>>(Promise.resolve());
  /** Bumped on every new seed so results of an abandoned investigation are dropped. */
  const generation = useRef(0);

  const commit = (g: Graph, added: GraphStep[]) => {
    graphRef.current = g;
    setGraph(g);
    setSteps((log) => appendSteps(log, added));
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
      setSteps((log) => appendSteps(log, [makeStep({ id: `expand:${entityId}`, label: 'Expand', source: SRC.spectrix, status: 'not_applicable', detail, entityId, at: new Date(now).toISOString() })]));
      return Promise.resolve();
    }
    return enqueue(entityId, (g) => runSteps(g, entityId, plan, DEPS));
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const begin = () => {
    generation.current++;
    tail.current = Promise.resolve();
    graphRef.current = emptyGraph();
    setGraph(graphRef.current);
    setSteps([]);
    setBusy([]);
    setError(null);
  };

  const reset = useCallback(() => {
    begin();
    setSeed(null);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const seedEntity = (kind: SeedKind, type: EntityType, value: string, attrs: Record<string, AttrValue> = {}): boolean => {
    const entity = makeEntity(type, value, { attrs });
    if (!entity) {
      setSeed(null);
      setError('That value is not something Spectrix can investigate.');
      return false;
    }
    setSeed({ kind, value: entity.value });
    commit(mergeDelta(emptyGraph(), { entities: [entity], edges: [], steps: [] }, Date.now()).graph, []);
    void expand(entity.id);
    return true;
  };

  /** Starts a new investigation from pasted text. Returns false when the text is not a usable seed. */
  const start = useCallback((raw: string): boolean => {
    begin();
    const found = detectSeed(raw);
    if (!found) {
      setSeed(null);
      setError('Paste an IP address, domain, URL, file hash, e-mail address, AS number or the headers of a message.');
      return false;
    }
    if (found.kind === 'message') {
      // The pasted text goes to the parser once and is never kept: the seed is the digest of the message entity.
      setSeed({ kind: 'message', value: '' });
      void enqueue('seed', (g) => runSteps(g, null, [messagePlan({ headers: found.value })], DEPS), (g) => {
        const message = Object.values(g.entities).find((e) => e.type === 'message');
        if (message) setSeed({ kind: 'message', value: message.value });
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

  return { seed, graph, steps, busy, error, start, startFile, expand, reset };
}
export type InvestigationApi = ReturnType<typeof useInvestigation>;
