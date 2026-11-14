import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { PageHeader, Card, Badge, DataTable, Empty, Spinner, type Tone } from '../components/ui';
import { Icon } from '../components/icons';
import { useQueryParam } from '../lib/router';
import { MAX_LOCAL_BYTES, fmtBytes } from '../lib/fileApi';
import { hashBytes } from '../../shared/fileAnalysis';
import { confidenceLevel } from '../../shared/graph/confidence';
import { planFor } from '../../shared/graph/plan';
import type { CheckStatus } from '../../shared/phishing/types';
import type { Entity, EntityType, Graph, GraphStep } from '../../shared/graph/types';
import { useInvestigation } from './investigate/useInvestigation';

const TYPE_LABEL: Record<EntityType, string> = {
  ip: 'IP', domain: 'Domain', url: 'URL', hash: 'File hash', email: 'E-mail', cert: 'Certificate', asn: 'ASN',
  malware: 'Malware family', actor: 'Actor', campaign: 'Campaign', message: 'Message',
};
const STATUS: Record<CheckStatus, { tone: Tone; label: string; icon: string }> = {
  complete: { tone: 'good', label: 'Complete', icon: 'check' },
  failed: { tone: 'bad', label: 'Failed', icon: 'x' },
  skipped: { tone: 'warn', label: 'Skipped', icon: 'info' },
  not_applicable: { tone: 'neutral', label: 'Not applicable', icon: 'info' },
};
const LEVEL_TONE: Record<ReturnType<typeof confidenceLevel>, Tone> = { high: 'good', medium: 'warn', low: 'neutral' };
const BTN = 'inline-flex h-7 items-center gap-1.5 rounded-md border border-line2 px-2 text-xs text-muted transition hover:border-teal/50 hover:text-teal disabled:opacity-50';

/** What an "Expand" click can do for an entity right now. */
function expandState(entity: Entity, now: number) {
  const passive = planFor(entity, { now }).length;
  const withActive = planFor(entity, { now, allowActive: true }).length;
  const ever = planFor({ ...entity, expanded: {} }, { now, allowActive: true }).length;
  return { passive: passive > 0, active: withActive > passive, upToDate: ever > 0 && withActive === 0, none: ever === 0 };
}

function EntityTable({ graph, busy, onExpand, onActive }: { graph: Graph; busy: string[]; onExpand: (id: string) => void; onActive: (id: string) => void }) {
  const now = Date.now();
  const rows = Object.values(graph.entities).map((e) => {
    const state = expandState(e, now);
    const running = busy.includes(e.id);
    return [
      <Badge key="t" tone="accent">{TYPE_LABEL[e.type]}</Badge>,
      <div key="v" className="min-w-0">
        <p className="break-all font-mono text-xs">{e.label}</p>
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

export default function InvestigatePage() {
  const inv = useInvestigation();
  const [q, setQ] = useQueryParam('q');
  const [text, setText] = useState(q);
  const [fileError, setFileError] = useState<string | null>(null);
  const [hashing, setHashing] = useState(false);
  /** Entity waiting for the analyst to confirm an active check. */
  const [pendingActive, setPendingActive] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  // A shared link (/investigate?q=…) starts the investigation; so does the omnibox.
  const started = useRef<string | null>(null);
  useEffect(() => {
    if (!q || started.current === q) return;
    started.current = q;
    setText(q);
    setPendingActive(null);
    inv.start(q);
  }, [q]); // eslint-disable-line react-hooks/exhaustive-deps

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const value = text.trim();
    if (!value) return;
    setFileError(null);
    setPendingActive(null);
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
      setPendingActive(null);
      inv.startFile(sha256, file.name, file.size);
    } catch {
      setFileError('The file could not be read.');
    } finally {
      setHashing(false);
      if (fileRef.current) fileRef.current.value = '';
    }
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
          {inv.seed && <button type="button" onClick={() => { started.current = null; setQ(null, true); setText(''); setPendingActive(null); inv.reset(); }} className="inline-flex h-9 items-center gap-2 rounded-lg border border-line2 px-3 text-sm text-muted hover:text-fg"><Icon name="refresh" size={15} /> New investigation</button>}
          <span className="text-xs text-faint">A file is hashed in your browser; only its SHA-256, name and size are used. A pasted message is parsed once and its text is not kept.</span>
        </div>
      </form>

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
          <Card title="Sources queried"><StepList steps={inv.steps} graph={inv.graph} /></Card>
          <Card title={`Entities (${entityCount})`}><EntityTable graph={inv.graph} busy={inv.busy} onExpand={(id) => void inv.expand(id)} onActive={setPendingActive} /></Card>
          <Card title={`Connections (${edgeCount})`}><EdgeTable graph={inv.graph} /></Card>
        </div>
      )}
    </div>
  );
}
