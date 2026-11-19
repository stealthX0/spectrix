import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { PageHeader, Card, Badge, DataTable, Empty, Spinner, type Tone } from '../components/ui';
import { Icon } from '../components/icons';
import { navigate, useQueryParam } from '../lib/router';
import { browserGraphStore, loadInvestigation, takeHandedOff } from '../lib/graphStore';
import { MAX_LOCAL_BYTES, fmtBytes } from '../lib/fileApi';
import { hashBytes } from '../../shared/fileAnalysis';
import { confidenceLevel } from '../../shared/graph/confidence';
import { bundle, filterGraph, sharedEntities, shortestPath, type GraphFilter } from '../../shared/graph/query';
import type { CheckStatus } from '../../shared/phishing/types';
import type { Graph, GraphStep, Investigation } from '../../shared/graph/types';
import { EntitySidebar, expandOptions } from './investigate/EntitySidebar';
import { ExportMenu } from './investigate/ExportMenu';
import { FilterBar } from './investigate/FilterBar';
import { GraphCanvas, TYPE_STYLE } from './investigate/GraphCanvas';
import { EMPTY_SAVED_INDEX, InvestigationList, type SavedIndex } from './investigate/InvestigationList';
import { Timeline } from './investigate/Timeline';
import { useInvestigation } from './investigate/useInvestigation';

const STATUS: Record<CheckStatus, { tone: Tone; label: string; icon: string }> = {
  complete: { tone: 'good', label: 'Complete', icon: 'check' },
  failed: { tone: 'bad', label: 'Failed', icon: 'x' },
  skipped: { tone: 'warn', label: 'Skipped', icon: 'info' },
  not_applicable: { tone: 'neutral', label: 'Not applicable', icon: 'info' },
};
const LEVEL_TONE: Record<ReturnType<typeof confidenceLevel>, Tone> = { high: 'good', medium: 'warn', low: 'neutral' };
const BTN = 'inline-flex h-7 items-center gap-1.5 rounded-md border border-line2 px-2 text-xs text-muted transition hover:border-teal/50 hover:text-teal disabled:opacity-50';

function EntityTable({ graph, busy, selected, onSelect, onExpand, onActive }: { graph: Graph; busy: string[]; selected: string[]; onSelect: (id: string) => void; onExpand: (id: string) => void; onActive: (id: string) => void }) {
  const now = Date.now();
  const rows = Object.values(graph.entities).map((e) => {
    const state = expandOptions(e, now);
    const running = busy.includes(e.id);
    return [
      <Badge key="t" tone={selected.includes(e.id) ? 'accent' : 'neutral'}>{TYPE_STYLE[e.type].label}</Badge>,
      <div key="v" className="min-w-0">
        <button type="button" onClick={() => onSelect(e.id)} title="Show details" className="break-all text-left font-mono text-xs hover:text-teal hover:underline">{e.label}</button>
        {e.label !== e.value && <p className="break-all font-mono text-[11px] text-faint">{e.value}</p>}
      </div>,
      <div key="g" className="flex flex-wrap gap-1">{e.tags.slice(0, 8).map((t) => <Badge key={t} tone={t.startsWith('threat:') ? 'bad' : 'neutral'}>{t}</Badge>)}</div>,
      <div key="x" className="flex flex-wrap items-center justify-end gap-1.5">
        {running && <Spinner label="Running" />}
        {!running && state.passive && <button type="button" className={BTN} onClick={() => onExpand(e.id)}><Icon name="bolt" size={12} /> Expand</button>}
        {!running && state.active && <button type="button" className={BTN} onClick={() => onActive(e.id)}><Icon name="warn" size={12} /> Active check</button>}
        {!running && state.upToDate && <span className="text-[11px] text-faint">Up to date</span>}
        {!running && state.none && <span className="text-[11px] text-faint">No source yet</span>}
      </div>,
    ];
  });
  return <DataTable head={['Type', 'Entity', 'Tags', '']} rows={rows} empty="No entities yet." />;
}

function EdgeTable({ graph }: { graph: Graph }) {
  const name = (id: string) => graph.entities[id]?.label ?? id;
  const rows = Object.values(graph.edges).map((e) => {
    const level = confidenceLevel(e.confidence);
    const inferred = e.evidence.every((ev) => ev.basis === 'inferred');
    return [
      <span key="f" className="break-all font-mono text-xs">{name(e.from)}</span>,
      <span key="r" className="whitespace-nowrap text-xs text-muted">{e.relation.replace(/_/g, ' ')}{inferred && <span className="text-faint"> (inferred)</span>}</span>,
      <span key="t" className="break-all font-mono text-xs">{name(e.to)}</span>,
      <Badge key="c" tone={LEVEL_TONE[level]} title="Confidence from 0 to 1, from the basis, reliability and age of the evidence">{level} · {e.confidence.toFixed(2)}</Badge>,
      <span key="s" className="text-xs text-muted">{[...new Set(e.evidence.map((ev) => ev.source))].join(', ')}</span>,
    ];
  });
  return <DataTable head={['From', 'Relation', 'To', 'Confidence', 'Sources']} rows={rows} empty="No connections yet." />;
}

function StepList({ steps, graph }: { steps: GraphStep[]; graph: Graph }) {
  if (!steps.length) return <p className="text-sm text-faint">No source has been queried yet.</p>;
  const order: Record<CheckStatus, number> = { failed: 0, skipped: 1, not_applicable: 2, complete: 3 };
  const sorted = [...steps].sort((a, b) => order[a.status] - order[b.status]);
  return (
    <ul className="space-y-1.5">
      {sorted.map((s) => (
        <li key={s.id} className="flex flex-wrap items-start gap-2 text-sm">
          <Badge tone={STATUS[s.status].tone}><Icon name={STATUS[s.status].icon} size={11} /> {STATUS[s.status].label}</Badge>
          <span className="font-medium">{s.label}</span>
          {s.entityId && <span className="break-all font-mono text-xs text-faint">{graph.entities[s.entityId]?.label ?? ''}</span>}
          {(s.detail ?? s.result) && <span className="text-xs text-muted">{s.detail ?? s.result}</span>}
        </li>
      ))}
    </ul>
  );
}

export default function InvestigatePage({ id }: { id?: string }) {
  const inv = useInvestigation();
  const [q, setQParam] = useQueryParam('q');
  /** On /investigate/<id>, anything that starts or opens another investigation goes back to /investigate first. */
  const setQ = (v: string | null, replace = false) => {
    if (id === undefined) setQParam(v, replace);
    else navigate(v ? `/investigate?q=${encodeURIComponent(v)}` : '/investigate', { replace });
  };
  const [text, setText] = useState(q);
  const [fileError, setFileError] = useState<string | null>(null);
  const [hashing, setHashing] = useState(false);
  /** Entity waiting for the analyst to confirm an active check. */
  const [pendingActive, setPendingActive] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const [filter, setFilter] = useState<GraphFilter>({});
  const [selected, setSelected] = useState<string[]>([]);
  /** Bundles the analyst clicked open. */
  const [openBundles, setOpenBundles] = useState<string[]>([]);
  /** Imports save outside the hook; counting them refreshes the saved list. */
  const [imports, setImports] = useState(0);
  const pngRef = useRef<(() => Promise<Blob | null>) | null>(null);
  /** What the saved list last read from the store. */
  const [saved, setSaved] = useState<SavedIndex>(EMPTY_SAVED_INDEX);
  /** Entities of this graph that other saved investigations also contain. */
  const shared = useMemo(() => sharedEntities(inv.id ?? '', inv.graph, saved.index), [inv.id, inv.graph, saved.index]);

  /** A new investigation starts with a clean view. */
  const clearView = () => {
    setPendingActive(null);
    setFilter({});
    setSelected([]);
    setOpenBundles([]);
  };

  const select = (id: string | null, additive = false) => setSelected((cur) => {
    if (id === null) return [];
    if (!additive) return [id];
    if (cur.includes(id)) return cur.filter((x) => x !== id);
    return [...cur.slice(-1), id]; // at most two: the pair for "why connected"
  });

  /** What the filters leave, before bundling: the tables show this. */
  const filtered = useMemo(() => filterGraph(inv.graph, { ...filter, keep: selected }), [inv.graph, filter, selected]);
  /** What the canvas draws: large fans folded into "+N" nodes unless they were clicked open. */
  const view = useMemo(() => {
    const folded = bundle(filtered);
    const reopened = folded.bundles.filter((b) => openBundles.includes(b.id) || b.members.some((m) => selected.includes(m)));
    if (reopened.length === 0) return folded;
    const members = new Set(reopened.flatMap((b) => b.members));
    const entities = { ...folded.graph.entities };
    const edges = { ...folded.graph.edges };
    for (const id of members) if (filtered.entities[id]) entities[id] = filtered.entities[id];
    for (const e of Object.values(filtered.edges)) if (members.has(e.from) || members.has(e.to)) edges[e.id] = e;
    return { graph: { entities, edges }, bundles: folded.bundles.filter((b) => !reopened.includes(b)) };
  }, [filtered, openBundles, selected]);
  const pathEdgeIds = useMemo(() => {
    if (selected.length < 2) return [];
    return (shortestPath(inv.graph, selected[0], selected[1]) ?? []).map((e) => e.id);
  }, [inv.graph, selected]);

  // The form, the omnibox and in-app links start an investigation (the seed travels in history state, not the URL).
  const started = useRef<string | null>(null);
  useEffect(() => {
    if (!q || started.current === q) return;
    started.current = q;
    setText(q);
    clearView();
    inv.start(q);
  }, [q]); // eslint-disable-line react-hooks/exhaustive-deps

  // /investigate/<id> shows that saved investigation (the phishing page hands off this way). Nothing is queried.
  useEffect(() => {
    if (id === undefined) return;
    let stale = false;
    const handed = takeHandedOff(id); // from the phishing page; present even when nothing could be saved
    void (handed ? Promise.resolve(handed) : loadInvestigation(id, browserGraphStore)).then((found) => {
      if (stale) return;
      started.current = null;
      setText('');
      clearView();
      if (found) {
        setFileError(null);
        inv.open(found);
      } else {
        inv.reset();
        setFileError('That investigation is not saved on this device. Investigations are kept in this browser only.');
      }
    });
    return () => { stale = true; };
  }, [id]); // eslint-disable-line react-hooks/exhaustive-deps

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const value = text.trim();
    if (!value) return;
    setFileError(null);
    clearView();
    if (/[\r\n]/.test(value)) {
      // A pasted message never goes into the address bar or stays in the form.
      started.current = null;
      setQ(null, true);
      if (inv.start(text)) setText('');
      return;
    }
    if (value === q) {
      started.current = q;
      inv.start(value);
    } else setQ(value);
  };

  const pickFile = async (file: File | undefined) => {
    if (!file) return;
    setFileError(null);
    if (file.size > MAX_LOCAL_BYTES) {
      setFileError(`That file is larger than ${fmtBytes(MAX_LOCAL_BYTES)}.`);
      return;
    }
    setHashing(true);
    try {
      const { sha256 } = await hashBytes(new Uint8Array(await file.arrayBuffer()));
      started.current = null;
      setQ(null, true);
      setText('');
      clearView();
      inv.startFile(sha256, file.name, file.size);
    } catch {
      setFileError('The file could not be read.');
    } finally {
      setHashing(false);
      if (fileRef.current) fileRef.current.value = '';
    }
  };

  /** Shows a saved or imported investigation instead of the current one. Nothing is queried. */
  const openSaved = (saved: Investigation) => {
    started.current = null;
    setQ(null, true);
    setText('');
    setFileError(null);
    clearView();
    inv.open(saved);
  };

  const entityCount = Object.keys(inv.graph.entities).length;
  const edgeCount = Object.keys(inv.graph.edges).length;
  const problems = useMemo(() => inv.steps.filter((s) => s.status === 'failed' || s.status === 'skipped').length, [inv.steps]);
  const pending = pendingActive ? inv.graph.entities[pendingActive] : undefined;

  return (
    <div>
      <PageHeader icon="link" title="Investigation Graph" blurb="Start from one indicator and expand it, one hop at a time, into the infrastructure around it." />

      <form onSubmit={submit} className="mb-5 rounded-xl border border-line bg-panel/90 p-3">
        <label htmlFor="investigate-seed" className="text-[11px] font-medium uppercase tracking-wider text-muted">Seed</label>
        <textarea
          id="investigate-seed"
          value={text}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey && !/[\r\n]/.test(text)) { e.preventDefault(); e.currentTarget.form?.requestSubmit(); } }}
          rows={/[\r\n]/.test(text) ? 6 : 1}
          placeholder="IP, domain, URL, file hash, e-mail address, AS number, or paste the headers of a message"
          spellCheck={false}
          autoCapitalize="off"
          autoComplete="off"
          className="mt-1 w-full rounded-lg border border-line2 bg-bg2 px-3 py-2 font-mono text-sm placeholder:text-faint focus:border-teal/60"
        />
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <button type="submit" className="inline-flex h-9 items-center gap-2 rounded-lg bg-teal px-4 text-sm font-semibold text-[#04202a] transition hover:brightness-110">
            <Icon name="search" size={15} strokeWidth={2.4} /> Investigate
          </button>
          <button type="button" disabled={hashing} onClick={() => fileRef.current?.click()} className="inline-flex h-9 items-center gap-2 rounded-lg border border-line2 px-3 text-sm text-muted hover:text-fg disabled:opacity-60">
            <Icon name="file" size={15} /> {hashing ? 'Hashing…' : 'Pick a file'}
          </button>
          <input ref={fileRef} type="file" className="hidden" aria-label="File to hash" onChange={(e) => void pickFile(e.target.files?.[0])} />
          {inv.seed && <button type="button" onClick={() => { started.current = null; setQ(null, true); setText(''); clearView(); inv.reset(); }} className="inline-flex h-9 items-center gap-2 rounded-lg border border-line2 px-3 text-sm text-muted hover:text-fg"><Icon name="refresh" size={15} /> New investigation</button>}
          <span className="text-xs text-faint">A file is hashed in your browser; only its SHA-256, name and size are used. A pasted message is parsed once and its text is not kept.</span>
        </div>
      </form>

      <InvestigationList version={inv.savedVersion + imports} currentId={inv.id} onOpen={openSaved} onIndex={setSaved} />
      <ExportMenu
        current={inv.snapshot}
        png={async () => (await pngRef.current?.()) ?? null}
        onImported={(imported) => { openSaved(imported); setImports((n) => n + 1); }}
      />

      {(inv.error || fileError) && (
        <div role="alert" className="mb-4 flex items-start gap-2 rounded-xl border border-rose/30 bg-rose/10 p-3 text-sm text-rose">
          <Icon name="warn" size={16} className="mt-0.5 shrink-0" /> <span>{inv.error ?? fileError}</span>
        </div>
      )}

      {pending && (
        <div role="alertdialog" aria-label="Confirm active check" className="mb-4 rounded-xl border border-amber/30 bg-amber/10 p-3 text-sm">
          <p className="flex items-start gap-2 text-amber"><Icon name="warn" size={16} className="mt-0.5 shrink-0" /> <span><b>This is an active check.</b> Spectrix will request <span className="break-all font-mono">{pending.label}</span> and follow its redirects, so the server behind it sees the request. Only do this for targets you are allowed to probe.</span></p>
          <div className="mt-2 flex gap-2">
            <button type="button" className="inline-flex h-8 items-center rounded-lg bg-amber px-3 text-xs font-semibold text-[#2a1c04]" onClick={() => { const id = pending.id; setPendingActive(null); void inv.expand(id, { allowActive: true }); }}>Run the active check</button>
            <button type="button" className="inline-flex h-8 items-center rounded-lg border border-line2 px-3 text-xs text-muted hover:text-fg" onClick={() => setPendingActive(null)}>Cancel</button>
          </div>
        </div>
      )}

      {!inv.seed ? (
        <Empty>Enter a seed to begin. Nothing is contacted until you do, and every source that fails or is skipped is listed.</Empty>
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
            <Badge tone="accent">{inv.seed.kind}</Badge>
            <span>{entityCount} {entityCount === 1 ? 'entity' : 'entities'}</span>
            <span>· {edgeCount} {edgeCount === 1 ? 'connection' : 'connections'}</span>
            {problems > 0 && <Badge tone="warn">{problems} {problems === 1 ? 'source' : 'sources'} failed or skipped</Badge>}
            {inv.busy.length > 0 && <Spinner label="Querying sources" />}
          </div>
          <div>
            <FilterBar graph={inv.graph} filter={filter} onChange={setFilter} shown={Object.keys(filtered.edges).length} total={edgeCount} />
            <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_22rem]">
              <GraphCanvas graph={view.graph} bundles={view.bundles} selected={selected} pathEdgeIds={pathEdgeIds} shared={shared} pngRef={pngRef} onSelect={select} onOpenBundle={(id) => setOpenBundles((cur) => [...cur, id])} />
              <EntitySidebar graph={inv.graph} selected={selected} busy={inv.busy} shared={shared} saved={saved} onSelect={(id) => select(id)} onExpand={(id, opts) => void inv.expand(id, opts)} onActive={setPendingActive} />
            </div>
          </div>
          <Card title="Timeline"><Timeline graph={inv.graph} filter={filter} onChange={setFilter} /></Card>
          <Card title="Sources queried"><StepList steps={inv.steps} graph={inv.graph} /></Card>
          <Card title={`Entities (${Object.keys(filtered.entities).length})`}><EntityTable graph={filtered} busy={inv.busy} selected={selected} onSelect={(id) => select(id)} onExpand={(id) => void inv.expand(id)} onActive={setPendingActive} /></Card>
          <Card title={`Connections (${Object.keys(filtered.edges).length})`}><EdgeTable graph={filtered} /></Card>
        </div>
      )}
    </div>
  );
}
