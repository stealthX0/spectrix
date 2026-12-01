import { useEffect, useMemo, useRef, useState } from 'react';
import { Spinner } from '../../components/ui';
import { computeVerdict } from '../../../shared/phishing/verdict';
import { dedupeFindings, sortFindings } from '../../../shared/phishing/findings';
import { buildReport, caseIdOf } from '../../../shared/phishing/report';
import { withEmailFileResults, type ParseStageResult } from '../../../shared/phishing/parse';
import type { PhishingInput } from '../../../shared/phishing/types';
import { newHistoryId, saveToHistory } from '../../lib/phishingHistory';
import { useAttachmentStage, type AttachmentStage } from './AttachmentPanel';
import { allCheckRows, buildPipeline } from './model';
import { useLinkStage, useSenderStage, type LinkStage, type SenderStage } from './hooks';
import { useRenderStage, type RenderStage } from './renderStage';
import { InvestigationDashboard } from './InvestigationDashboard';
import { useQrStage, type QrStage } from './qrStage';
import { qrFindings } from '../../../shared/phishing/qr';
import { NO_ACTIVE_SCANS, type ScanChoices } from './formHelpers';

export interface ResultsShellProps {
  r: ParseStageResult;
  input: PhishingInput;
  /** Files attached in the form: inspected in the browser and looked up by hash as part of the analysis. */
  files?: File[];
  /** The subset of `files` extracted from the loaded email file: the message's own attachments, not hand-dropped files. */
  fromEmail?: ReadonlySet<File>;
  /** Pictures embedded in the email body: only scanned for QR codes, in the browser. */
  inlineImages?: File[];
  /** Opt-ins chosen on the form for this investigation (link visits, VirusTotal uploads). Both off when absent. */
  scan?: ScanChoices;
  /** When the analyst pressed Analyse (epoch ms), for the analysis time. */
  startedAt: number;
  historyEnabled?: boolean;
  onHistorySaved?: () => void;
  /** Callback to reset to input form for a new analysis. */
  onNewAnalysis?: () => void;
  /** Called once when all lookup stages settle and the dashboard is about to render. */
  onReady?: () => void;
}

/**
 * Owns the stage hooks (sender, links, attachments). They all start as soon as the parse result arrives, and NOTHING is
 * scored or shown until every one of them has finished: while lookups are outstanding only a progress list is rendered,
 * so no provisional verdict, score or confidence is ever displayed. The finished report is the six-tab view below.
 */
/** Stable empty defaults: a fresh `[]` per render would re-run every hook keyed on these arrays (QR decoding, attachments). */
const NO_FILES: File[] = [];

export function ResultsShell({ r, input, files = NO_FILES, fromEmail, inlineImages = NO_FILES, scan = NO_ACTIVE_SCANS, startedAt, historyEnabled = false, onHistorySaved, onNewAnalysis, onReady }: ResultsShellProps) {
  const sender = useSenderStage(r);
  const att = useAttachmentStage(r, files, fromEmail, scan.uploadFiles, input);
  // The link investigation starts once the attachments' content was read, so the URLs found inside them are investigated too.
  const attachmentUrls = useMemo(() => (att.contentUrls ?? []).map((u) => u.url), [att.contentUrls]);
  // QR codes in images and PDFs are decoded in the browser; their links join the link investigation (source 'qr').
  const qr = useQrStage(files, inlineImages);
  const qrUrls = useMemo(() => qr.links.map((l) => l.url), [qr.links]);
  const qrTargeted = useMemo(() => new Set(qr.links.filter((l) => l.fragmentEmail).map((l) => l.url)), [qr.links]);
  const links = useLinkStage(r, input, scan.visitLinks, { urls: attachmentUrls, ready: att.contentUrlsReady ?? true }, { urls: qrUrls, ready: qr.ready, fragmentEmail: qrTargeted });
  const render = useRenderStage(links);
  const ready = sender.settled && links.settled && att.settled && render.settled;
  const firedReady = useRef(false);
  useEffect(() => {
    if (ready && !firedReady.current) { firedReady.current = true; onReady?.(); }
  }, [ready, onReady]);
  return ready
    ? <FinishedReport r={r} input={input} sender={sender} links={links} att={att} render={render} qr={qr} startedAt={startedAt} historyEnabled={historyEnabled} onHistorySaved={onHistorySaved} onNewAnalysis={onNewAnalysis} />
    : <RunningChecks sender={sender} links={links} att={att} render={render} qrReady={qr.ready} linkCount={r.links.length} fileCount={files.length} />;
}

/** What the analyst sees while the lookups run: one line per stage, and no result. */
function RunningChecks({ sender, links, att, render, qrReady = true, linkCount, fileCount }: { sender: SenderStage; links: LinkStage; att: AttachmentStage; render: RenderStage; qrReady?: boolean; linkCount: number; fileCount: number }) {
  const renderDone = render.rows.filter((x) => x.status === 'final').length;
  const total = sender.plan.requests.length;
  const done = total - sender.running;
  const rows: { id: string; label: string; state: 'done' | 'running' | 'none'; note: string }[] = [
    { id: 'parse', label: 'Message parsed', state: 'done', note: 'headers, links, attachments and wording' },
    { id: 'sender', label: 'Sender intelligence', state: total === 0 ? 'none' : sender.settled ? 'done' : 'running', note: total === 0 ? 'nothing to look up' : `${done} of ${total} lookups finished` },
    { id: 'attachments', label: 'Attachments', state: att.settled ? 'done' : 'running', note: fileCount > 0 ? `${fileCount} file${fileCount === 1 ? '' : 's'}: content analysis, hash lookups and VirusTotal active scan (can take a few minutes)` : 'content analysis and hash lookups' },
    { id: 'links', label: 'Links', state: links.settled ? (linkCount === 0 && !links.stage ? 'none' : 'done') : 'running', note: !att.contentUrlsReady && att.contentUrlsReady !== undefined ? 'waiting for the URLs inside the attachments' : !qrReady ? 'waiting for QR codes in images and PDFs to be decoded on this device' : linkCount === 0 && !links.stage && links.settled ? 'no links found' : `${linkCount} link${linkCount === 1 ? '' : 's'} in the message${att.contentUrls?.length ? ` and ${att.contentUrls.length} from attachments` : ''} being checked` },
    { id: 'render', label: 'Rendered pages', state: !links.settled ? 'running' : render.settled && !render.rows.length ? 'none' : render.settled ? 'done' : 'running', note: !links.settled ? (links.active ? 'waiting for the link lookups' : 'not selected: "Visit the links" was not ticked') : !links.active ? 'not selected: "Visit the links" was not ticked' : render.rows.length ? `${renderDone} of ${render.rows.length} pages rendered by a remote browser (2 at a time)` : 'nothing to render' },
  ];
  return (
    <div className="ph-results space-y-3 rounded-xl border border-line bg-bg2/60 p-4" role="status" aria-live="polite">
      <Spinner label="Running all checks. The verdict appears when every lookup has finished." />
      <ul className="space-y-1.5 text-sm">
        {rows.map((x) => (
          <li key={x.id} className="flex flex-wrap items-center gap-2">
            <span aria-hidden className="w-4 text-center text-muted">{x.state === 'done' ? '✓' : x.state === 'running' ? '…' : '·'}</span>
            <span className="font-medium">{x.label}</span>
            <span className="text-xs text-muted">{x.state === 'running' ? 'running: ' : ''}{x.note}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** The single-page investigation dashboard. Mounted only after every stage has settled, so the verdict is computed once from complete evidence. */
export function FinishedReport({ r: parsed, input, sender, links, att, render, qr, startedAt, historyEnabled, onHistorySaved, onNewAnalysis }: { r: ParseStageResult; input: PhishingInput; sender: SenderStage; links: LinkStage; att: AttachmentStage; render?: RenderStage; qr?: QrStage; startedAt: number; historyEnabled: boolean; onHistorySaved?: () => void; onNewAnalysis?: () => void }) {
  // The loaded email file's attachments were hashed and inspected in the browser: fold that in so the inventory, coverage
  // and report treat them as the message's own attachments.
  const r = useMemo(() => withEmailFileResults(parsed, att.emailFileResults), [parsed, att.emailFileResults]);
  const qrFound = useMemo(() => (qr ? qrFindings(qr.state.codes, {
    lureWording: r.findings.some((f) => f.id === 'content_qr_lure'),
    verdicts: Object.fromEntries(Object.entries(links.stage?.lookups ?? {}).map(([u, l]) => [u, l.verdict])),
  }) : []), [qr, r.findings, links.stage]);
  const findings = useMemo(() => sortFindings(dedupeFindings([...r.findings, ...sender.findings, ...(links.stage?.findings ?? []), ...(render?.findings ?? []), ...att.findings, ...qrFound])), [r.findings, sender.findings, links.stage, render?.findings, att.findings, qrFound]);
  const rows = useMemo(() => allCheckRows({ parse: r.checks, skipped: sender.plan.skipped, slots: sender.slots, links: [...(qr ? [qr.check] : []), ...(links.stage?.checks ?? []), ...(render?.checks ?? [])], attachments: att.checks }), [r.checks, sender.plan.skipped, sender.slots, links.stage, render?.checks, att.checks, qr]);
  const verdict = useMemo(() => computeVerdict({ parse: r, findings, checks: rows.map((c) => ({ id: c.id, label: c.label, status: c.status, result: c.result ?? null, detail: c.detail })) }), [r, findings, rows]);
  const pipeline = useMemo(() => buildPipeline(rows, { provisional: verdict.provisional, unavailable: verdict.label === 'analysis_unavailable' }), [rows, verdict]);
  // History: one entry per investigation, updated as lookups complete. Only the exported report is stored. Its id is also
  // the Case ID shown on the dashboard and written into every export.
  const runId = useRef<string>('');
  if (!runId.current) runId.current = newHistoryId(startedAt);
  const report = useMemo(() => buildReport({ verdict, findings, checks: rows.map((c) => ({ id: c.id, label: c.label, stage: c.stage, status: c.status, result: c.result, detail: c.detail })), parse: r, urlStage: links.stage, generatedAt: Date.now(), caseId: caseIdOf(runId.current) }), [verdict, findings, rows, r, links.stage]);

  useEffect(() => {
    if (!historyEnabled) return;
    saveToHistory(report, { id: runId.current });
    onHistorySaved?.();
  }, [report, historyEnabled]); // eslint-disable-line react-hooks/exhaustive-deps

  // Printing shows every collapsed section, then puts them back.
  const root = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const opened: HTMLDetailsElement[] = [];
    const before = () => root.current?.querySelectorAll('details').forEach((d) => { if (!d.open) { d.open = true; opened.push(d); } });
    const after = () => { opened.splice(0).forEach((d) => { d.open = false; }); };
    window.addEventListener('beforeprint', before);
    window.addEventListener('afterprint', after);
    return () => { window.removeEventListener('beforeprint', before); window.removeEventListener('afterprint', after); };
  }, []);

  return (
    <div ref={root}>
      <InvestigationDashboard
        r={r} input={input} verdict={verdict} findings={findings} rows={rows}
        pipeline={pipeline} report={report}
        sender={sender} links={links} att={att} render={render} startedAt={startedAt}
        onNewAnalysis={onNewAnalysis} historyEnabled={historyEnabled}
      />
    </div>
  );
}
