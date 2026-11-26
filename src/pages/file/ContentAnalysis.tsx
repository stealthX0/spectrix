/**
 * "Content analysis" on the File page: what was found INSIDE the file (documents, archives, scripts), the findings, the
 * container tree, the URLs with their lookup and capture state, embedded-file hashes and an escaped text excerpt.
 * Everything extracted is hostile text: it is rendered as React text only (never HTML), URLs are defanged and never
 * links, and the section never calls a file safe.
 */
import { useState, type ReactNode } from 'react';
import { Badge, Card, CopyButton, Spinner, type Tone } from '../../components/ui';
import { Icon } from '../../components/icons';
import { CaptureNotDone, CaptureView } from '../../components/sandbox/CaptureView';
import { useCaptureFlags } from '../../components/sandbox/CaptureSettings';
import { Indicator, Section, btn, small } from '../../components/sandbox/common';
import { resultState } from '../../components/sandbox/sandboxApi';
import { overviewLine } from '../../../shared/fileContent/enrich';
import { NOT_AN_ALL_CLEAR } from '../../../shared/fileContent/score';
import type { ContentEntry, ContentFinding, ContentReport } from '../../../shared/fileContent/types';
import type { PipelineState } from '../../lib/fileContentPipeline';
import type { ContentState } from './useContentAnalysis';
import { canCapture, canLookup, captureView, lookupView, sourceText, shownUrl, type StepView } from './contentView';

const SEV_TONE: Record<string, Tone> = { high: 'bad', medium: 'warn', low: 'info', info: 'neutral' };
const fmt = (n: number | null) => (n === null ? '?' : n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);

function Step({ v }: { v: StepView }) {
  return (
    <span className="block text-xs">
      <Badge tone={v.tone}>{v.label}</Badge>
      {v.detail && <span className="mt-0.5 block break-words text-faint">{v.detail}</span>}
    </span>
  );
}

export function ContentFindings({ findings }: { findings: ContentFinding[] }) {
  if (!findings.length) return <p className="text-sm text-muted">No suspicious traits found in the content that could be read.</p>;
  return (
    <ul className="space-y-2">
      {findings.map((f, i) => (
        <li key={i} className="flex items-start gap-2 text-sm">
          <Badge tone={SEV_TONE[f.severity]}>{f.severity}</Badge>
          <span className="min-w-0 flex-1">
            <span className="font-medium">{f.title}</span>
            {f.detail && <span className="block text-xs text-muted">{f.detail}</span>}
            {!!f.evidence?.length && (
              <ul className="mt-1 space-y-0.5">
                {f.evidence.map((e, j) => <li key={j} className="break-all font-mono text-[11px] text-faint">{e.entry}: {e.excerpt}</li>)}
              </ul>
            )}
          </span>
        </li>
      ))}
    </ul>
  );
}

/** Rows rendered at first, and how many more each "show more" adds: large results are paged, not rendered at once. */
export const PAGE = { first: 80, more: 500 } as const;

function More({ shown, total, onMore, onLess }: { shown: number; total: number; onMore: () => void; onLess: () => void }) {
  if (total <= PAGE.first) return null;
  return (
    <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-faint">
      <span>Showing {Math.min(shown, total)} of {total}.</span>
      {shown < total && <button type="button" className={small} onClick={onMore}>Show {Math.min(PAGE.more, total - shown)} more</button>}
      {shown > PAGE.first && <button type="button" className={small} onClick={onLess}>Show fewer</button>}
    </div>
  );
}

function Tree({ entries }: { entries: ContentEntry[] }) {
  const [limit, setLimit] = useState<number>(PAGE.first);
  const shown = entries.slice(0, limit);
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-xs">
        <thead className="text-[11px] uppercase tracking-wider text-muted"><tr><th className="py-1 pr-3">File</th><th className="pr-3">Type</th><th className="pr-3">Size</th><th className="pr-3">SHA-256</th><th>Flags</th></tr></thead>
        <tbody>
          {shown.map((e) => (
            <tr key={e.id} className="border-t border-line/60 align-top">
              <td className="py-1 pr-3 font-mono break-all" style={{ paddingLeft: `${Math.min(e.depth, 6) * 12}px` }}>{e.path.split(' › ').pop()}</td>
              <td className="pr-3">{e.typeLabel}</td>
              <td className="pr-3 whitespace-nowrap">{fmt(e.size)}</td>
              <td className="pr-3">{e.sha256 ? <span className="inline-flex items-center gap-1"><code className="font-mono">{e.sha256.slice(0, 12)}…</code><CopyButton text={e.sha256} /></span> : <span className="text-faint">not read</span>}</td>
              <td className="space-x-1">
                {e.flags.map((f) => <Badge key={f} tone={/executable|script|shortcut|macro|disguised|encrypted|name:/.test(f) ? 'warn' : 'neutral'}>{f}</Badge>)}
                {e.status === 'not-opened' && <Badge tone="info" title={e.reason ?? ''}>not opened: {e.reason}</Badge>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <More shown={limit} total={entries.length} onMore={() => setLimit(limit + PAGE.more)} onLess={() => setLimit(PAGE.first)} />
    </div>
  );
}

function UrlTable({ report, pipe, onLookup, onCapture }: { report: ContentReport; pipe: PipelineState; onLookup: (u: string) => void; onCapture: (u: string) => void }) {
  const { flags } = useCaptureFlags();
  const [limit, setLimit] = useState<number>(PAGE.first);
  if (!report.urls.length) return <p className="text-sm text-muted">No URLs were found in the readable content.{report.urlsIgnored ? ` ${report.urlsIgnored} XML namespace identifier${report.urlsIgnored === 1 ? ' was' : 's were'} not counted as links.` : ''}</p>;
  const allRows = pipe.urls.length ? pipe.urls : report.urls.map((record) => ({ record, lookup: { status: 'idle' } as const, capture: { status: 'idle' } as const }));
  const rows = allRows.slice(0, limit);
  return (
    <div className="space-y-2">
      <p className="text-xs text-faint">
        {report.urlTotal} URL{report.urlTotal === 1 ? '' : 's'} found; {report.urls.length} listed{report.urlsCut ? `, ${report.urlsCut} not kept (the analysis keeps at most ${report.urls.length})` : ''}. The links are never requested from your device; lookups are passive and pages are only visited by the remote browser.
        {report.urlsRejected ? ` ${report.urlsRejected} candidate${report.urlsRejected === 1 ? '' : 's'} could not be parsed as a URL.` : ''}
        {report.urlsIgnored ? ` ${report.urlsIgnored} XML namespace identifier${report.urlsIgnored === 1 ? ' was' : 's were'} not counted as links.` : ''}
      </p>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="text-[11px] uppercase tracking-wider text-muted"><tr><th className="py-1 pr-3">URL</th><th className="pr-3">Found in</th><th className="pr-3">Lookup</th><th className="pr-3">Rendered page</th><th>Actions</th></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.record.url} className="border-t border-line/60 align-top">
                <td className="py-1.5 pr-3"><Indicator value={r.record.url} max={90} /><span className="mt-0.5 block text-[11px] text-faint">{r.record.reasons.join(' · ')}</span></td>
                <td className="pr-3">{r.record.sources.slice(0, 3).map((s, i) => <span key={i} className="block break-all"><span className="font-medium">{sourceText(s)}</span> <span className="text-faint">{s.entry.split(' › ').slice(-2).join(' › ')}</span></span>)}{r.record.hits > 1 && <span className="text-faint">{r.record.hits} occurrences</span>}</td>
                <td className="pr-3"><Step v={lookupView(r.lookup)} /></td>
                <td className="pr-3"><Step v={captureView(r.capture)} /></td>
                <td className="space-y-1">
                  {canLookup(r.lookup) && <button type="button" className={small} onClick={() => onLookup(r.record.url)}>Look up</button>}
                  {canCapture(r.capture) && <button type="button" className={small} onClick={() => onCapture(r.record.url)}>Capture</button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <More shown={limit} total={allRows.length} onMore={() => setLimit(limit + PAGE.more)} onLess={() => setLimit(PAGE.first)} />
      {allRows.filter((r) => r.capture.status === 'done').map((r) => r.capture.status === 'done' && (
        <details key={`c-${r.record.url}`} className="rounded-lg border border-line/70 p-3">
          <summary className="cursor-pointer text-sm">Rendered page for <span className="font-mono">{shownUrl(r.record.url, 70)}</span></summary>
          <div className="mt-3">
            {r.capture.result.status === 'captured'
              ? <CaptureView result={r.capture.result} lookup={r.lookup.status === 'done' ? r.lookup.result : null} saveFlags={flags} state={resultState(r.capture.result, 'Page as first loaded')} />
              : <CaptureNotDone result={r.capture.result} what="Capture" />}
          </div>
        </details>
      ))}
    </div>
  );
}

function Hashes({ pipe, report, onLookup }: { pipe: PipelineState; report: ContentReport; onLookup: (h: string) => void }) {
  if (!report.embedded.length) return null;
  const rows = pipe.hashes.length ? pipe.hashes : report.embedded.map((file) => ({ file, lookup: { status: 'idle' } as const }));
  return (
    <Section title="Embedded files (hash lookup)" note="Only the SHA-256 of each file is looked up. No embedded file is uploaded anywhere.">
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <tbody>
            {rows.map((r) => {
              const v = r.lookup.status === 'done'
                ? ({ tone: (r.lookup.result.virustotal?.malicious ?? 0) > 0 || r.lookup.result.malwarebazaar?.observed ? 'bad' : 'neutral', label: (r.lookup.result.virustotal?.malicious ?? 0) > 0 ? `${r.lookup.result.virustotal!.malicious} VirusTotal detections` : r.lookup.result.malwarebazaar?.observed ? 'Listed by MalwareBazaar' : 'Not known to the databases (not proof of safety)' } as StepView)
                : r.lookup.status === 'idle' ? ({ tone: 'neutral', label: 'Not looked up' } as StepView)
                  : r.lookup.status === 'queued' ? ({ tone: 'neutral', label: 'Queued' } as StepView)
                    : r.lookup.status === 'running' ? ({ tone: 'info', label: 'Looking up…' } as StepView)
                      : ({ tone: r.lookup.status === 'failed' ? 'bad' : 'warn', label: r.lookup.status === 'failed' ? 'Failed' : 'Skipped', detail: r.lookup.reason } as StepView);
              return (
                <tr key={r.file.sha256} className="border-t border-line/60 align-top">
                  <td className="py-1.5 pr-3 font-mono break-all">{r.file.entry.split(' › ').pop()} <span className="text-faint">({r.file.why})</span></td>
                  <td className="pr-3"><span className="inline-flex items-center gap-1"><code className="font-mono">{r.file.sha256.slice(0, 12)}…</code><CopyButton text={r.file.sha256} /></span></td>
                  <td className="pr-3"><Step v={v} /></td>
                  <td>{(r.lookup.status === 'idle' || r.lookup.status === 'skipped' || r.lookup.status === 'failed') && <button type="button" className={small} onClick={() => onLookup(r.file.sha256)}>Look up hash</button>}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </Section>
  );
}

export interface ContentAnalysisProps {
  state: ContentState;
  pipe: PipelineState;
  onCancel: () => void;
  onLookupUrl: (u: string) => void;
  onCaptureUrl: (u: string) => void;
  onLookupHash: (h: string) => void;
  onOpenGraph: () => void;
  onCopyMarkdown: () => void;
  note?: string | null;
  /** Redact token-like query values in the Markdown export and the graph. */
  redact: boolean;
  onRedactChange: (v: boolean) => void;
  /** Findings including those from lookups (the File page merges them into the file's own level). */
  findings: ContentFinding[];
  /** Machine translation of foreign-language wording, while it runs (the result is in the findings). */
  translating?: string | null;
}

export function ContentAnalysis(p: ContentAnalysisProps): ReactNode {
  const s = p.state;
  if (s.status === 'idle') return null;
  return (
    <Card title="Content analysis" action={s.status === 'done' ? <Badge tone="info">analysed in your browser</Badge> : undefined}>
      <div className="space-y-5">
        {s.status === 'running' && (
          <div role="status" className="flex flex-wrap items-center gap-3 text-sm text-muted">
            <Spinner label="Opening the file" />
            <span>Opening the file and reading what is inside{s.files ? `: ${s.files} file${s.files === 1 ? '' : 's'} so far` : ''}.</span>
            <button type="button" className={btn} onClick={p.onCancel}>Cancel</button>
          </div>
        )}
        {s.status === 'stopped' && (
          <div role="status" className="rounded-lg border border-amber/40 bg-amber/10 p-3 text-sm text-amber">
            {s.reason === 'timeout' ? 'Analysis stopped: limit reached (time). The file took too long to read, which can itself be a sign of a hostile file. Nothing about its content is known from this step.' : 'Analysis cancelled. Nothing about this file\'s content is known from this step.'}
          </div>
        )}
        {s.status === 'unavailable' && <div role="alert" className="rounded-lg border border-amber/40 bg-amber/10 p-3 text-sm text-amber">Content analysis did not run: {s.message}</div>}
        {s.status === 'failed' && <div role="alert" className="rounded-lg border border-rose/40 bg-rose/10 p-3 text-sm text-rose">The content could not be analysed: {s.message}</div>}
        {s.status === 'done' && <Done report={s.report} {...p} />}
      </div>
    </Card>
  );
}

function Done({ report, pipe, findings, ...p }: { report: ContentReport } & ContentAnalysisProps) {
  const bad = findings.filter((f) => f.severity !== 'info').length;
  const unchecked = pipe.urls.filter((u) => u.lookup.status === 'idle').length;
  return (
    <>
      <div className="space-y-2">
        <p className="text-sm">
          {report.typeLabel}: opened {report.stats.files} file{report.stats.files === 1 ? '' : 's'}, found {report.urlTotal} URL{report.urlTotal === 1 ? '' : 's'}, {bad} finding{bad === 1 ? '' : 's'} worth reading{report.notOpened.length ? `, ${report.notOpened.length} part${report.notOpened.length === 1 ? '' : 's'} not opened` : ''}.
        </p>
        {(pipe.urls.length > 0 || pipe.hashes.length > 0) && <p className="text-sm text-muted">{overviewLine(report.urlTotal, pipe.urls, pipe.hashes)}{unchecked > 0 ? ` ${unchecked} URL${unchecked === 1 ? ' was' : 's were'} not checked automatically (use Look up).` : ''}</p>}
        <p className="text-xs text-faint">{NOT_AN_ALL_CLEAR}</p>
        {p.translating && <div role="status" className="flex items-center gap-2 text-xs text-muted"><Spinner label={p.translating} /></div>}
        {pipe.pausedFor && <p role="status" className="text-xs text-amber">{pipe.pausedFor}</p>}
        {pipe.stopped && <p role="status" className="text-xs text-amber">{pipe.stopped}</p>}
        {report.truncated.length > 0 && (
          <div role="status" className="rounded-lg border border-amber/40 bg-amber/10 p-3 text-xs text-amber">
            <p className="font-medium">Analysis truncated: a limit was reached</p>
            <ul className="mt-1 list-disc pl-4">{report.truncated.map((t) => <li key={t.limit}>{t.detail}</li>)}</ul>
          </div>
        )}
        {report.notOpened.length > 0 && (
          <details className="text-xs text-muted"><summary className="cursor-pointer">Not opened ({report.notOpened.length})</summary>
            <ul className="mt-1 list-disc pl-4">{report.notOpened.slice(0, 40).map((n, i) => <li key={i} className="break-all"><span className="font-mono">{n.entry.split(' › ').slice(-2).join(' › ')}</span>: {n.reason}</li>)}</ul>
          </details>
        )}
      </div>
      <Section title="Findings from the content"><ContentFindings findings={findings} /></Section>
      <Section title="Files inside"><Tree entries={report.entries} /></Section>
      <Section title="URLs"><UrlTable report={report} pipe={pipe} onLookup={p.onLookupUrl} onCapture={p.onCaptureUrl} /></Section>
      <Hashes pipe={pipe} report={report} onLookup={p.onLookupHash} />
      {report.excerpt && (
        <details className="rounded-lg border border-line/70 p-3">
          <summary className="cursor-pointer text-sm">Extracted text and macro source (escaped excerpt)</summary>
          <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-muted">{report.excerpt}</pre>
        </details>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" className={btn} onClick={p.onOpenGraph}><Icon name="network" size={14} /> Open in investigation graph</button>
        <button type="button" className={btn} onClick={p.onCopyMarkdown}><Icon name="copy" size={14} /> Copy Markdown summary</button>
        <label className="inline-flex items-center gap-1.5 text-xs text-muted" title="Query values that look like tokens or e-mail addresses are replaced by REDACTED in the Markdown summary and in the graph">
          <input type="checkbox" checked={p.redact} onChange={(e) => p.onRedactChange(e.target.checked)} /> Redact tokens in export and graph
        </label>
        {p.note && <span role="status" className="text-xs text-muted">{p.note}</span>}
      </div>
    </>
  );
}
