/** History: attempts (grouped by mock), scoreboards, weak concepts, trend line, export/import, flagged items, clear. */
import { useEffect, useRef, useState } from 'react';
import { conceptCard } from '../../../shared/pbq/concepts';
import { flagsMarkdown } from '../../../shared/pbq/debriefText';
import { DIFFICULTY } from '../../../shared/pbq/difficulty';
import { exportProgress, importProgress } from '../../../shared/pbq/importExport';
import { FLAGS, SELFCHECK } from '../../../shared/pbq/lists';
import { AGGREGATES, ATTEMPTS, CONCEPT_SLOT, weakConcepts, type Agg, type Attempt } from '../../../shared/pbq/progress';
import { currentVersion } from '../../../shared/pbq/registry';
import { pctText } from '../../../shared/pbq/scoring';
import { clearAll, readSlot } from '../../../shared/pbq/storage';
import { DOMAINS, TOPICS } from '../../../shared/pbq/topics';
import { kv, now } from '../../lib/pbq/browser';
import { ConfirmDialog } from '../cysa/Overlays';
import { downloadText } from '../phishing/exportActions';
import { Btn, MODE_LABEL, Tag } from './ui';

const fmt = (t: number) => { const d = new Date(t); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')} ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`; };
const mean = (a?: Agg) => (a && a.last.length ? a.last.reduce((s, x) => s + x, 0) / a.last.length : null);

function Trend({ points }: { points: number[] }) {
  if (points.length < 2) return <p className="text-sm text-muted">The trend line appears after two counted attempts.</p>;
  const W = 320; const H = 90; const step = W / (points.length - 1);
  const d = points.map((p, i) => `${i ? 'L' : 'M'}${(i * step).toFixed(1)},${(H - p * H).toFixed(1)}`).join(' ');
  return (
    <figure>
      <svg viewBox={`-4 -4 ${W + 8} ${H + 8}`} className="h-auto w-full max-w-md" role="img" aria-label={`Score trend over the last ${points.length} counted attempts, from ${pctText(points[0])} to ${pctText(points[points.length - 1])}`}>
        <line x1={0} y1={H / 2} x2={W} y2={H / 2} className="stroke-line" strokeDasharray="4 4" />
        <path d={d} fill="none" className="stroke-teal" strokeWidth={2.5} />
        {points.map((p, i) => <circle key={i} cx={i * step} cy={H - p * H} r={3.5} className="fill-teal" />)}
      </svg>
      <figcaption className="text-xs text-muted">Last {points.length} counted attempts (replays excluded). Dashed line: 50%.</figcaption>
    </figure>
  );
}

export function History({ onBack, onReplay }: { onBack: () => void; onReplay: (code: string) => void }) {
  const [tick, setTick] = useState(0);
  const [msg, setMsg] = useState('');
  const [confirmClear, setConfirmClear] = useState(false);
  const [importMode, setImportMode] = useState<'merge' | 'replace'>('merge');
  const [pendingReplace, setPendingReplace] = useState<File | null>(null);
  const file = useRef<HTMLInputElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => { heading.current?.focus(); }, []);
  useEffect(() => { const on = (e: StorageEvent) => { if (!e.key || e.key.startsWith('spectrix.pbq.')) setTick((t) => t + 1); }; window.addEventListener('storage', on); return () => window.removeEventListener('storage', on); }, []);
  void tick;
  const attempts = readSlot(kv, ATTEMPTS).slice().reverse();
  const aggs = readSlot(kv, AGGREGATES);
  const weak = weakConcepts(readSlot(kv, CONCEPT_SLOT), 6);
  const flags = readSlot(kv, FLAGS);
  const selfcheck = readSlot(kv, SELFCHECK);
  const trend = attempts.filter((a) => !a.isReplay).slice(0, 30).reverse().map((a) => a.pct);
  const groups: { mockId?: string; list: Attempt[] }[] = [];
  for (const a of attempts) {
    const g = a.mockId ? groups.find((x) => x.mockId === a.mockId) : undefined;
    if (g) g.list.push(a); else groups.push({ mockId: a.mockId, list: [a] });
  }
  const onFile = async (f: File | undefined, confirmed = false) => {
    if (!f) return;
    if (f.size > 1_000_000) { setMsg('That file is larger than 1 MB, so it was not imported.'); if (file.current) file.current.value = ''; return; }
    if (importMode === 'replace' && !confirmed) { setPendingReplace(f); return; }
    const r = importProgress(kv, await f.text(), importMode);
    setMsg(r.ok ? `Imported ${r.added} attempt${r.added === 1 ? '' : 's'}${r.skipped ? `, skipped ${r.skipped} already present` : ''}${r.rejected ? `, rejected ${r.rejected} invalid` : ''}.` : r.error);
    setTick((t) => t + 1);
    if (file.current) file.current.value = '';
  };
  return (
    <div>
      <div className="flex flex-wrap items-center gap-2">
        <h1 ref={heading} tabIndex={-1} className="mr-auto text-xl font-semibold outline-none">PBQ history</h1>
        <Btn onClick={onBack}>Back to PBQ home</Btn>
      </div>
      <p role="status" aria-live="polite" className="mt-1 text-sm text-teal">{msg}</p>
      {!attempts.length ? (
        <div className="mt-4 rounded-2xl border border-line bg-panel/60 p-6 text-center">
          <p className="text-lg font-semibold">No attempts yet</p>
          <p className="mt-1 text-muted">Finish a PBQ and your scores, weak concepts and trend will show up here. Everything stays on this device.</p>
        </div>
      ) : (
        <>
          <section className="mt-4 grid gap-4 lg:grid-cols-2">
            <div className="rounded-2xl border border-line bg-panel/60 p-3">
              <h2 className="mb-2 font-semibold">Scoreboard by topic</h2>
              <table className="w-full text-sm"><thead><tr className="text-left text-muted"><th className="py-1">Topic</th><th>Counted</th><th>Recent avg</th></tr></thead>
                <tbody>{TOPICS.map((t) => { const a = aggs.topics[t.id]; const m = mean(a); return <tr key={t.id} className="border-t border-line"><td className="py-1.5 pr-2">{t.short}</td><td>{a?.count ?? 0}</td><td>{m === null ? '—' : pctText(m)}</td></tr>; })}</tbody></table>
              <h2 className="mb-2 mt-4 font-semibold">By domain</h2>
              <table className="w-full text-sm"><thead><tr className="text-left text-muted"><th className="py-1">Domain</th><th>Counted</th><th>Recent avg</th></tr></thead><tbody>{DOMAINS.map((d) => { const a = aggs.domains[d]; const m = mean(a); return <tr key={d} className="border-t border-line"><td className="py-1.5 pr-2">{d}</td><td>{a?.count ?? 0}</td><td>{m === null ? '—' : pctText(m)}</td></tr>; })}</tbody></table>
            </div>
            <div className="rounded-2xl border border-line bg-panel/60 p-3">
              <h2 className="mb-2 font-semibold">Trend</h2>
              <Trend points={trend} />
              <h2 className="mb-2 mt-4 font-semibold">Weakest concepts</h2>
              {weak.length ? <ul className="space-y-2 text-sm">{weak.map((w) => { const c = conceptCard(w.id); return <li key={w.id}><b>{c?.title ?? w.id}</b> <span className="text-muted">(weight {w.weight.toFixed(1)})</span>{c && <p className="text-muted">{c.body}</p>}</li>; })}</ul> : <p className="text-sm text-muted">No weak concepts right now.</p>}
            </div>
          </section>
          <section className="mt-4">
            <h2 className="mb-2 font-semibold">Attempts</h2>
            <ul className="space-y-2">
              {groups.map((g, gi) => (
                <li key={g.mockId ?? `${g.list[0].id}-${gi}`} className="rounded-2xl border border-line bg-panel/60 p-3 text-sm">
                  {g.mockId && <p className="mb-1 font-semibold">Mock exam · {g.list.length} PBQs · {pctText(g.list.reduce((s, a) => s + a.earned, 0) / Math.max(1e-9, g.list.reduce((s, a) => s + a.possible, 0)))}</p>}
                  {g.list.map((a) => {
                    const stale = a.templateIds.some((id, i) => currentVersion(id) !== undefined && currentVersion(id) !== a.versions[i]);
                    return (
                      <div key={a.id} className="flex flex-wrap items-center gap-2 border-t border-line py-1.5 first:border-0">
                        <span className="font-mono text-xs">{fmt(a.at)}</span>
                        <b>{pctText(a.pct)}</b>
                        <span>{a.topic === 'mixed' ? 'Mixed' : TOPICS.find((t) => t.id === a.topic)?.short}</span>
                        <Tag>{MODE_LABEL[a.mode]}</Tag><Tag>{DIFFICULTY[a.level].label}</Tag>
                        {a.isReplay && <Tag tone="sky">Replay</Tag>}
                        <code className="break-all text-xs text-muted">{a.code}</code>
                        <Btn kind="ghost" onClick={() => onReplay(a.code)}>Replay</Btn>
                        {stale && <span className="text-xs text-amber">Template changed since: a replay may differ.</span>}
                      </div>
                    );
                  })}
                </li>
              ))}
            </ul>
          </section>
        </>
      )}
      <section className="mt-6 rounded-2xl border border-line bg-panel/60 p-3">
        <h2 className="mb-2 font-semibold">Your data</h2>
        <p className="mb-2 text-sm text-muted">Progress lives only in this browser. Export it to move devices; nothing is uploaded anywhere.</p>
        <div className="flex flex-wrap items-center gap-2">
          <Btn onClick={() => downloadText(`spectrix-pbq-progress-${now()}.json`, exportProgress(kv, now()), 'application/json')}>Export progress (JSON)</Btn>
          <fieldset className="flex items-center gap-3">
            <legend className="sr-only">When importing</legend>
            <label className="flex min-h-11 items-center gap-1 text-sm"><input type="radio" name="pbq-import-mode" className="size-5 accent-teal" checked={importMode === 'merge'} onChange={() => setImportMode('merge')} /> Merge</label>
            <label className="flex min-h-11 items-center gap-1 text-sm"><input type="radio" name="pbq-import-mode" className="size-5 accent-teal" checked={importMode === 'replace'} onChange={() => setImportMode('replace')} /> Replace</label>
          </fieldset>
          <Btn onClick={() => file.current?.click()}>Import progress…</Btn>
          <input ref={file} type="file" accept="application/json,.json" className="sr-only" tabIndex={-1} aria-hidden="true" onChange={(e) => onFile(e.target.files?.[0])} />
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <span className="text-sm">{flags.length} reported question{flags.length === 1 ? '' : 's'}{flags.length ? ` (${flags.filter((f) => f.category === 'inaccuracy').length} inaccuracy, ${flags.filter((f) => f.category !== 'inaccuracy').length} bad question)` : ''}</span>
          <Btn disabled={!flags.length} onClick={() => downloadText(`pbq-flagged-${now()}.json`, JSON.stringify(flags, null, 2), 'application/json')}>Download flagged (JSON)</Btn>
          <Btn disabled={!flags.length} onClick={() => downloadText(`pbq-flagged-${now()}.md`, flagsMarkdown(flags), 'text/markdown')}>Download flagged (Markdown)</Btn>
          {selfcheck.length > 0 && <span className="text-xs text-muted">{selfcheck.length} self-check re-roll{selfcheck.length === 1 ? '' : 's'} recorded</span>}
        </div>
        <Btn kind="danger" className="mt-3" onClick={() => setConfirmClear(true)}>Clear all PBQ data</Btn>
      </section>
      {pendingReplace && (
        <ConfirmDialog title="Replace your progress?" confirmLabel="Replace" danger onConfirm={() => { const f = pendingReplace; setPendingReplace(null); void onFile(f, true); }} onCancel={() => { setPendingReplace(null); if (file.current) file.current.value = ''; }}>
          Importing with Replace overwrites your attempts, scoreboards and concept weights on this device with the contents of {pendingReplace.name}. Use Merge to keep what you have.
        </ConfirmDialog>
      )}
      {confirmClear && (
        <ConfirmDialog title="Clear all PBQ data?" confirmLabel="Clear everything" danger onConfirm={() => { const n = clearAll(kv); setConfirmClear(false); setMsg(`Cleared ${n} stored item${n === 1 ? '' : 's'}.`); setTick((t) => t + 1); }} onCancel={() => setConfirmClear(false)}>
          This removes attempts, scoreboards, concept weights, settings, reports and any unfinished PBQ from this browser. It cannot be undone.
        </ConfirmDialog>
      )}
    </div>
  );
}
