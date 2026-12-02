import { useEffect, useMemo, useRef, useState } from 'react';
import { dmyTimeLocal } from '../../../shared/dates';
import { Icon, type IconName } from '../../components/icons';
import type { ParseStageResult } from '../../../shared/phishing/parse';
import type { PhishingInput, Finding, Severity } from '../../../shared/phishing/types';
import type { Verdict, VerdictLabel } from '../../../shared/phishing/verdict';
import { VERDICT_TEXT } from '../../../shared/phishing/verdict';
import type { Report } from '../../../shared/phishing/report';
import type { CheckRowX, PipelineChip } from './model';
import { ExportBar } from './ExportBar';
import { ReportView } from './ReportView';
import { TabList, TabPanel } from './Tabs';
import { AnalystLabel } from './AnalystLabel';
import { ContentPanel } from './ContentPanel';
import { HeadersTab } from './HeadersTab';
import { SenderTab } from './SenderTab';
import { UrlTab } from './UrlTab';
import { AttachmentTab } from './AttachmentPanel';
import { EvidenceTab } from './EvidenceTab';
import { TabFindings, SEV_RANK } from './common';
import { identityFindings } from './SenderTab';
import { KeyFindings, RiskByArea, ReasoningCard, areaStates, type AnalysisTab } from './OverviewParts';
import type { SenderStage, LinkStage } from './hooks';
import type { AttachmentStage } from './AttachmentPanel';
import type { RenderStage } from './renderStage';
import { navigate } from '../../lib/router';
import { browserGraphStore, handOffInvestigation, saveInvestigation } from '../../lib/graphStore';
import { labelOf } from '../../../shared/phishing/sender';
import attackGroups from '../../data/attack-groups.json';
import { applyAttribution, type AttackData } from '../../../shared/graph/attribution';
import { makeStep } from '../../../shared/graph/ids';
import { mergeDelta, trimSteps } from '../../../shared/graph/merge';
import { phishingToDeltas, type PhishingLookups } from '../../../shared/graph/normalize/phishing';
import { emptyGraph } from '../../../shared/graph/types';
import type { Graph, GraphStep, Investigation } from '../../../shared/graph/types';

/* ─── colour maps ─── */
const verdictAccent: Record<VerdictLabel, string> = {
  malicious: 'text-danger', suspicious: 'text-warn', likely_legitimate: 'text-teal',
  inconclusive: 'text-sky', analysis_unavailable: 'text-muted',
};
/** Verdict card: tinted gradient, coloured border and a soft glow in the verdict colour. */
const verdictBannerBg: Record<VerdictLabel, string> = {
  malicious: 'border-[#ef4444]/80 bg-gradient-to-r from-[#ef4444]/30 via-[#ef4444]/15 to-[#ef4444]/10 shadow-[0_0_24px_-6px_rgba(239,68,68,0.5)]',
  suspicious: 'border-[#facc15]/70 bg-gradient-to-r from-[#facc15]/25 via-[#facc15]/12 to-[#facc15]/8 shadow-[0_0_24px_-6px_rgba(250,204,21,0.45)]',
  // Neutral teal, not green: "no indicators found" is not a safety verdict (26 Nov review, F-10).
  likely_legitimate: 'border-teal/60 bg-gradient-to-r from-teal/20 via-teal/10 to-teal/5',
  inconclusive: 'border-sky/70 bg-gradient-to-r from-sky/25 via-sky/12 to-sky/8 shadow-[0_0_24px_-6px_rgba(56,189,248,0.4)]',
  analysis_unavailable: 'border-line bg-gradient-to-r from-line/40 to-line/15',
};
/** Card title shown on the dashboard (the report and exports keep the short VERDICT_TEXT labels). */
const verdictTitle: Record<VerdictLabel, string> = {
  malicious: 'Malicious Email Detected',
  suspicious: 'Suspicious Email Detected',
  likely_legitimate: 'No Threat Indicators Found',
  inconclusive: 'Inconclusive Result',
  analysis_unavailable: 'Analysis Unavailable',
};
/** Solid fill for the verdict icon. */
const verdictFill: Record<VerdictLabel, string> = {
  malicious: '#ef4444', suspicious: '#facc15', likely_legitimate: '#2dd4bf', inconclusive: '#38bdf8', analysis_unavailable: '#56688d',
};
/** Gauge arc colours as theme variables (applied through style: SVG presentation attributes do not resolve var()). */
const verdictGaugeHex: Record<VerdictLabel, string> = {
  malicious: 'var(--color-danger)', suspicious: 'var(--color-warn)', likely_legitimate: 'var(--color-teal)',
  inconclusive: 'var(--color-sky)', analysis_unavailable: 'var(--color-faint)',
};
const verdictPillBg: Record<VerdictLabel, string> = {
  malicious: 'bg-[#dc2626] text-white',
  suspicious: 'bg-[#facc15] text-[#1f1a00]',
  likely_legitimate: 'bg-teal/25 text-fg',
  inconclusive: 'bg-sky/30 text-fg',
  analysis_unavailable: 'bg-line/60 text-fg',
};
/** Solid classification pill in the Detailed Analysis overview. */
const verdictSolidPill: Record<VerdictLabel, string> = {
  malicious: 'bg-[#dc2626] text-white', suspicious: 'bg-[#facc15] text-[#1f1a00]', likely_legitimate: 'bg-[#0f766e] text-white',
  inconclusive: 'bg-[#0369a1] text-white', analysis_unavailable: 'bg-line text-fg',
};
const verdictWord: Record<VerdictLabel, string> = {
  malicious: 'Malicious', suspicious: 'Suspicious', likely_legitimate: 'No indicators found', inconclusive: 'Inconclusive', analysis_unavailable: 'Unavailable',
};

/* ─── tab definitions ─── */
const ANALYSIS_TABS: { id: AnalysisTab; label: string }[] = [
  { id: 'overview', label: 'Overview' },
  { id: 'sender', label: 'Sender Analysis' },
  { id: 'urls', label: 'Link Analysis' },
  { id: 'attachments', label: 'Attachments' },
  { id: 'domain', label: 'Domain & IP Intelligence' },
  { id: 'content', label: 'Content Analysis' },
  { id: 'evidence', label: 'Evidence' },
];

/* ─── props ─── */
export interface DashboardProps {
  r: ParseStageResult;
  input: PhishingInput;
  verdict: Verdict;
  findings: Finding[];
  rows: CheckRowX[];
  pipeline: PipelineChip[];
  report: Report;
  sender: SenderStage;
  links: LinkStage;
  att: AttachmentStage;
  /** The rendered-page stage (Browserless), when it ran. */
  render?: RenderStage;
  startedAt: number;
  onNewAnalysis?: () => void;
  /** The page's saving switch (history and analyst labels). Off unless set. */
  historyEnabled?: boolean;
  /** Tab shown first (Overview unless set; used by previews and tests). */
  initialTab?: AnalysisTab;
}

/* ─── hand-off to the investigation graph ─── */
const LINK_STEP = 'Link lookups';

/**
 * The analysis as an investigation rooted at the message: the parse result plus every lookup payload the sender and
 * attachment stages hold, and every full link lookup. A lookup that failed, returned nothing or was still running becomes
 * a step, and so do the links that had no full lookup. Null when the message has no usable identity.
 * Only indicators are read, minimised (see shared/graph/normalize/phishing.ts): no body text, subject or other header
 * values, attachment names, link query strings or file bytes. Attribution is applied as on the Investigate page.
 */
export function handoffInvestigation(parts: Pick<DashboardProps, 'r' | 'sender' | 'att'> & Partial<Pick<DashboardProps, 'links'>>, now: number, id: string): Investigation | null {
  const { r, sender, att } = parts;
  const stage = parts.links?.stage ?? null;
  const at = new Date(now).toISOString();
  const lookups: Required<PhishingLookups> = { ip: [], url: [], file: [], email: [] };
  const extra: GraphStep[] = [];
  const note = (label: string, status: GraphStep['status'], detail: string) => extra.push(makeStep({ id: `handoff|${label}`, label, source: label, status, detail, at }));

  for (const slot of sender.slots) {
    const kind = slot.req.check;
    if (kind !== 'ip' && kind !== 'usercheck' && kind !== 'ipqs') continue; // the other checks have no graph normalizer
    const data = slot.res?.data;
    if (data?.check === 'ip') lookups.ip.push(data.value);
    else if (data?.check === 'usercheck' || data?.check === 'ipqs') lookups.email.push(data.value);
    else if (slot.state === 'running') note(labelOf(slot.req), 'skipped', 'Still running when the graph was opened. Expand the entity in the graph to query it.');
    else note(labelOf(slot.req), 'failed', slot.error ?? 'The lookup returned no data.');
  }
  for (const res of att.results) {
    if (res.data) lookups.file.push(res.data);
    else note(`File reputation: ${res.request.hash}`, 'failed', 'The hash lookup returned no data.');
  }
  // Links: every full lookup the phishing page made is carried over; the rest are named as failed or not looked up.
  lookups.url.push(...Object.values(stage?.lookupData ?? {}));
  for (const [url, why] of Object.entries(stage?.lookupErrors ?? {})) note(`URL lookup: ${url.slice(0, 200)}`, 'failed', why);
  const total = stage ? stage.ranked.length : r.indicators.urls.length;
  const unchecked = stage ? stage.ranked.filter((l) => !stage.lookupData?.[l.url] && !stage.lookupErrors[l.url]).length : total;
  if (unchecked > 0) note(LINK_STEP, 'skipped', `${unchecked} of ${total} ${total === 1 ? 'link' : 'links'} had no full lookup on the phishing page. Expand a link in the graph to query its sources.`);

  let graph: Graph = emptyGraph();
  const steps: GraphStep[] = [];
  for (const delta of phishingToDeltas(r, lookups, { collectedAt: at })) {
    // As the graph runner does: ATT&CK group links and claim tags are added before each merge.
    const merged = mergeDelta(graph, applyAttribution(graph, delta, attackGroups as unknown as AttackData), now);
    graph = merged.graph;
    steps.push(...merged.steps);
  }
  const message = Object.values(graph.entities).find((e) => e.type === 'message');
  if (!message) return null;
  for (const s of extra) s.entityId = message.id;
  return {
    schemaVersion: 1, id, title: message.label.slice(0, 200), seed: { kind: 'message', value: message.value },
    createdAt: at, updatedAt: at, graph, steps: trimSteps([...steps, ...extra]), notes: '',
  };
}

/**
 * "Open in graph" with its failure paths (26 Nov review, F-17): a hand-off that throws (unusual data in a normalizer or the
 * merge) or a save that fails ends with a visible error and the button usable again, never "Opening…" for ever.
 */
export async function runOpenInGraph(
  build: () => Investigation | null,
  setState: (s: { busy: boolean; error: string | null }) => void,
  deps: { handOff: (inv: Investigation) => void; save: (inv: Investigation) => Promise<unknown>; go: (path: string) => void } = {
    handOff: handOffInvestigation, save: (inv) => saveInvestigation(inv, { store: browserGraphStore }), go: navigate,
  },
): Promise<void> {
  setState({ busy: true, error: null });
  try {
    const inv = build();
    if (!inv) { setState({ busy: false, error: 'This message has nothing to graph.' }); return; }
    // The graph opens either way: when saving is off or storage is unavailable it is handed over in memory only.
    deps.handOff(inv);
    await deps.save(inv);
    setState({ busy: false, error: null });
    deps.go(`/investigate/${encodeURIComponent(inv.id)}`);
  } catch (e) {
    setState({ busy: false, error: `The graph could not be opened: ${e instanceof Error ? e.message : 'unknown error'}.` });
  }
}

/* ═══════════════════════════════════════════════════════════
   Semicircle Risk Gauge
   ═══════════════════════════════════════════════════════════ */
function SemiGauge({ score, label }: { score: number; label: VerdictLabel }) {
  // Score sits low inside the arc, level with its ends; "Risk Score" sits just below the ends.
  const r = 92, cx = 110, cy = 104;
  const arc = Math.PI * r;
  const pct = Math.max(0, Math.min(100, score));
  const offset = arc * (1 - pct / 100);
  const color = verdictGaugeHex[label];
  return (
    <svg viewBox="0 0 220 140" className="w-[240px]" role="img" aria-label={`Risk score ${score} out of 100`}>
      <path d={`M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`} fill="none" strokeWidth={18} className="stroke-line2" />
      <path d={`M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`} fill="none" strokeWidth={18}
        strokeDasharray={arc} strokeDashoffset={offset} style={{ stroke: color, transition: 'stroke-dashoffset 1s ease' }} />
      <text x={cx} y={cy - 6} textAnchor="middle" className="fill-fg" fontSize="25" fontWeight="600">{score} / 100</text>
      <text x={cx} y={cy + 17} textAnchor="middle" className="fill-muted" fontSize="12.5">Risk Score</text>
    </svg>
  );
}

/* ═══════════════════════════════════════════════════════════
   Verdict glyph: solid warning triangle, or an info mark (never a check: a clean result is not a safety verdict)
   ═══════════════════════════════════════════════════════════ */
function VerdictGlyph({ label }: { label: VerdictLabel }) {
  const fill = verdictFill[label];
  if (label === 'malicious' || label === 'suspicious') {
    return (
      <svg viewBox="0 0 64 56" className="h-[40px] w-[46px] shrink-0" aria-hidden>
        <path d="M28.5 4.2a4 4 0 0 1 7 0l26.6 46a4 4 0 0 1-3.5 6H5.4a4 4 0 0 1-3.5-6z" fill={fill} />
        <rect x="29" y="18" width="6" height="21" rx="3" fill="#1a0b0b" />
        <circle cx="32" cy="46" r="3.6" fill="#1a0b0b" />
      </svg>
    );
  }
  return (
    <div className="grid size-10 shrink-0 place-items-center rounded-full" style={{ background: fill }}>
      <Icon name="info" size={24} className="text-[#0b1220]" strokeWidth={2.6} />
    </div>
  );
}

/** Tab-bar count chip, tinted by the worst severity among that tab's findings. */
const countChip: Record<Severity, string> = {
  critical: 'bg-rose/20 text-rose', high: 'bg-rose/20 text-rose', medium: 'bg-amber/20 text-amber', low: 'bg-sky/15 text-sky', info: 'bg-line/50 text-muted',
};
const worst = (fs: Finding[]): Severity | null => fs.reduce<Severity | null>((w, f) => (w === null || SEV_RANK[f.severity] < SEV_RANK[w] ? f.severity : w), null);

/* ═══════════════════════════════════════════════════════════
   THE FULL-PAGE DASHBOARD
   ═══════════════════════════════════════════════════════════ */
export function InvestigationDashboard({ r, input, verdict, findings, rows, pipeline, report, sender, links, att, render, startedAt, onNewAnalysis, historyEnabled = false, initialTab = 'overview' }: DashboardProps) {
  const [activeTab, setActiveTab] = useState<AnalysisTab>(initialTab);
  const heading = useRef<HTMLHeadingElement>(null);
  const detail = useRef<HTMLElement>(null);
  /** Opens a tab and brings the Detailed Analysis section into view (used by the Key Findings cards and Risk by Area). */
  const openTab = (tab: AnalysisTab) => { setActiveTab(tab); detail.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }); };
  useEffect(() => { heading.current?.focus(); }, []);

  /** "Open in graph": saves the analysis as an investigation on this device and shows it. */
  const [graphState, setGraphState] = useState<{ busy: boolean; error: string | null }>({ busy: false, error: null });
  const openInGraph = () => runOpenInGraph(() => {
    const now = Date.now();
    return handoffInvestigation({ r, sender, att, links }, now, `g-${now.toString(36)}-${Math.random().toString(36).slice(2, 8)}`);
  }, setGraphState);

  /* ── derived data ── */
  const fx = r.forensics;
  const meta = VERDICT_TEXT[verdict.label];
  // The sender's e-mail address only, never the display name ("Name <user@domain>" -> "user@domain").
  const fromHeader = fx?.summary.from ?? '';
  const from = fx?.addresses.from[0]?.address
    ?? r.indicators.emails.find((e) => e.roles.includes('from'))?.address
    ?? /<([^<>\s]+@[^<>\s]+)>/.exec(fromHeader)?.[1]
    ?? /[^\s<>"';,]+@[^\s<>"';,]+/.exec(fromHeader)?.[0]
    ?? '—';
  const fromDomain = /@([^\s<>"';,]+)/.exec(from)?.[1]?.toLowerCase() ?? '—';
  // The IP that connected to the receiving server; for internal Microsoft 365 mail, the sending device's IP.
  const senderIp = fx?.trust.connectingIp ?? fx?.internal?.clientIp ?? '—';
  const linkCount = r.links.length;
  const attachmentCount = r.attachments.filter((a) => !a.inline).length;
  const analysisTime = useMemo(() => ((Date.now() - startedAt) / 1000).toFixed(1), [startedAt]);
  // The Case ID is the history entry's id, and it is in every export (26 Nov review, F-14).
  const caseId = report.caseId ?? 'not assigned';

  /* per-area state (tone, score, findings) shared by Key Findings, Risk by Area and the bottom panels */
  const areas = useMemo(() => areaStates(verdict, findings), [verdict, findings]);

  /* findings shown in each tab, and the tab-bar counts */
  const tabFindings = useMemo(() => {
    const ident = identityFindings(findings);
    const identIds = new Set(ident);
    return {
      sender: ident,
      urls: findings.filter((f) => f.dimension === 'url'),
      attachments: findings.filter((f) => f.dimension === 'attachment'),
      domain: findings.filter((f) => f.dimension === 'authentication' || f.dimension === 'infrastructure'),
      content: findings.filter((f) => f.dimension === 'content' && !identIds.has(f)),
      evidence: findings,
    } as Partial<Record<AnalysisTab, Finding[]>>;
  }, [findings]);

  const threatType = threatTypeOf(verdict);
  const areaCoverage = coverageByArea(verdict, r, rows);


  return (
    <div className="ph-results flex min-h-screen flex-col bg-bg" role="region" aria-label="Investigation results">

      {/* Print / "Save as PDF" prints the whole report, not the active tab (26 Nov review, F-11). */}
      <div className="ph-print-report hidden print:block">
        <ReportView report={report} mode="print" />
      </div>

      {/* ═══════════ TOP HEADER BAR (full width) ═══════════ */}
      <header className="flex shrink-0 items-center justify-between border-b border-line/50 bg-bg2 px-6 py-3 print:hidden">
        <div className="flex items-center gap-3">
          <div className="grid size-10 shrink-0 place-items-center rounded-xl bg-sky/10 ring-1 ring-sky/25">
            <Icon name="shield" size={22} className="text-sky" />
          </div>
          <div className="text-base font-bold text-fg leading-snug">Email Investigation Dashboard</div>
        </div>
        <div className="flex items-center gap-4 text-xs text-muted">
          <span>{dmyTimeLocal(startedAt)}</span>
        </div>
      </header>

      {/* ═══════════ BODY: sidebar + main ═══════════ */}
      <div className="flex flex-1 overflow-hidden print:hidden">

      {/* ═══════════ LEFT SIDEBAR ═══════════ */}
      {/* No background or border of its own: the cards sit directly on the page. The width follows the longest value
          (e.g. a long sender address) between 280 and 400 px; past that the value wraps instead of being cut off. */}
      <aside className="ph-db-sidebar-scroll hidden h-full w-fit min-w-[280px] max-w-[400px] shrink-0 overflow-y-auto lg:block">

        <div className="space-y-3 px-3 py-4">

          {/* ── Investigation Summary card ── */}
          <div className="rounded-xl border border-line/50 bg-panel">
            <div className="px-4 pt-3 pb-2 border-b border-line/30">
              <h3 className="text-sm font-bold text-fg">Investigation Summary</h3>
            </div>
            <div className="space-y-2.5 px-4 py-3">
              <SFieldRow label="Case ID" value={caseId} mono />
              <SFieldRow label="Analyzed At" value={dmyTimeLocal(startedAt) ?? ''} />
              <SFieldRow label="Analysis Time" value={`${analysisTime} seconds`} />
            </div>
          </div>

          {/* ── Input Details card ── */}
          <div className="rounded-xl border border-line/50 bg-panel">
            <div className="px-4 pt-3 pb-2">
              <h3 className="text-sm font-bold text-fg">Input Details</h3>
            </div>
            <div className="space-y-3 px-4 pb-4">
              <InputRow icon="mail" iconBg="bg-sky/15 text-sky" label="From" value={from} />
              <InputRow icon="globe" iconBg="bg-teal/15 text-teal" label="Domain" value={fromDomain} />
              <InputRow icon="network" iconBg="bg-amber/15 text-amber" label="Sender IP" value={senderIp} />
              <InputRow icon="shield" iconBg="bg-green/15 text-green" label="Links Found" value={String(linkCount)} />
              <InputRow icon="file" iconBg="bg-rose/15 text-rose" label="Attachments" value={String(attachmentCount)} />
            </div>
          </div>

        </div>
      </aside>

      {/* ═══════════ MAIN CONTENT ═══════════ */}
      <div className="flex-1 overflow-y-auto">

        {/* ── Scrollable content ── */}
        <div className="space-y-5 p-5">

          {/* ── Verdict card: its own bordered box, separated from the top header ── */}
          <div className={`flex items-center justify-between gap-5 rounded-xl border-2 px-5 py-3.5 ${verdictBannerBg[verdict.label]}`}>
            <div className="flex min-w-0 items-center gap-4">
              <VerdictGlyph label={verdict.label} />
              <div className="min-w-0">
                <h2 ref={heading} tabIndex={-1} className={`text-[22px] font-bold leading-tight tracking-tight focus:outline-none ${verdictAccent[verdict.label]}`}>
                  {verdict.highRisk ? 'High-Risk Suspicious Email' : verdictTitle[verdict.label]}
                </h2>
                <p className="mt-0.5 text-sm text-fg/85">{verdict.headline}</p>
                {/* The caveat sits in the banner, legible (text-muted), not only in the footer (26 Nov review, F-10). */}
                <p className="mt-1 text-xs text-muted">{meta.short} Decision support for an analyst, not a guarantee.</p>
              </div>
            </div>
            <div className="flex shrink-0 flex-wrap items-center justify-end gap-2">
              <div className={`rounded-full px-4 py-1.5 text-sm font-semibold tabular-nums ${verdictPillBg[verdict.label]}`}>
                Risk Score: {verdict.risk} / 100
              </div>
            </div>
          </div>

          {/* ── Mobile-only sidebar summary (hidden on lg) ── */}
          <div className="rounded-xl border border-line bg-bg2/60 p-4 lg:hidden">
            <div className="flex flex-wrap gap-x-6 gap-y-2 text-xs">
              <span><span className="text-faint">Case:</span> <span className="font-mono">{caseId}</span></span>
              <span><span className="text-faint">From:</span> <span className="font-mono">{from}</span></span>
              <span><span className="text-faint">Domain:</span> {fromDomain}</span>
              <span><span className="text-faint">IP:</span> {senderIp}</span>
              <span><span className="text-faint">Links:</span> {linkCount}</span>
              <span><span className="text-faint">Attachments:</span> {attachmentCount}</span>
              <span><span className="text-faint">Time:</span> {analysisTime}s</span>
            </div>
          </div>

          {/* ── KEY FINDINGS ── */}
          <div>
            <h3 className="mb-3 text-lg font-bold text-fg">Key Findings</h3>
            <KeyFindings areas={areas} checks={rows} malicious={verdict.label === 'malicious'} onOpen={openTab} />
          </div>

          {/* ── DETAILED ANALYSIS ── */}
          {/* Sized to the active tab: Overview's 600px + 960px columns, drawn at 85% scale, need about 1350px; the detail
              tabs keep a readable 1180px column, so the box shrinks to that instead of leaving empty space on the right. */}
          <section ref={detail} className={`${activeTab === 'overview' ? 'max-w-[1390px]' : 'max-w-[1222px]'} scroll-mt-4 rounded-xl border border-line/70 bg-panel px-5 pb-5 pt-4`}>
            <h3 className="text-lg font-bold text-fg">Detailed Analysis</h3>
            {/* Tab bar: WAI-ARIA tabs with arrow / Home / End keys and a roving tab stop (26 Nov review, F-15) */}
            <TabList prefix="ph-db" variant="underline" ariaLabel="Detailed analysis sections" value={activeTab} onChange={setActiveTab}
              tabs={ANALYSIS_TABS.map((t) => {
                const fs = tabFindings[t.id];
                const w = fs ? worst(fs) : null;
                return fs && fs.length > 0 && w
                  ? { ...t, badge: <span className={`ml-0.5 rounded-full px-1.5 py-0.5 text-[11px] font-semibold tabular-nums ${t.id === 'evidence' ? countChip.info : countChip[w]}`}>{fs.length}</span>, badgeLabel: `${fs.length} finding${fs.length === 1 ? '' : 's'}` }
                  : t;
              })} />

            {/* Tab content: one panel per tab (aria-controls targets), the selected one rendered */}
            {ANALYSIS_TABS.filter((t) => t.id !== activeTab).map((t) => <TabPanel key={t.id} prefix="ph-db" id={t.id} active={false} />)}
            <TabPanel prefix="ph-db" id={activeTab} active>
            <div className="ph-db-detail-content">
              {activeTab === 'overview' && (
                // ph-overview-compact draws the whole Overview (boxes and text) at 85% size; the other tabs are unchanged.
                <div className="ph-overview-compact grid items-start gap-6 xl:grid-cols-[minmax(0,600px)_minmax(0,960px)]">
                  <div className="space-y-5">
                    <div className="grid items-center gap-6 sm:grid-cols-[240px_minmax(0,1fr)]">
                      {/* Risk gauge */}
                      <div className="flex justify-center">
                        <SemiGauge score={verdict.risk} label={verdict.label} />
                      </div>

                      {/* Classification: label / value rows, values close to their labels */}
                      <dl className="grid grid-cols-[auto_1fr] items-center gap-x-8 gap-y-3.5 text-[15px]">
                        <dt className="text-fg/80">Classification</dt>
                        <dd><span className={`inline-block rounded-full px-3.5 py-1 text-sm font-semibold ${verdictSolidPill[verdict.label]}`}>{verdictWord[verdict.label]}{verdict.highRisk ? ' · high risk' : ''}</span></dd>
                        <dt className="text-fg/80">Confidence</dt>
                        <dd className="font-bold text-fg" title={verdict.confidence.notes.join(' ') || undefined}>{verdict.confidence.score}% <span className="text-xs font-normal capitalize text-muted">({verdict.confidence.level})</span></dd>
                        <dt className="text-fg/80">Threat Type</dt>
                        <dd className="font-bold text-fg">{threatType}</dd>
                        <dt className="text-fg/80">Coverage</dt>
                        <dd className="text-fg" title="Share of the planned checks that returned an answer, by area">
                          <span className="font-bold">{Math.round(verdict.coverage * 100)}%</span>
                          {areaCoverage.length > 0 && <span className="mt-1 block text-xs font-normal text-muted">{areaCoverage.join(' · ')}</span>}
                        </dd>
                      </dl>
                    </div>
                    <RiskByArea areas={areas} onOpen={openTab} />
                  </div>

                  <ReasoningCard verdict={verdict} />
                </div>
              )}

              {/* Detail tabs keep a readable width instead of stretching rows and cards across very wide screens. */}
              {activeTab !== 'overview' && (
                <div className="max-w-[1180px]">
                  {activeTab === 'sender' && <SenderTab slots={sender.slots} skipped={sender.plan.skipped} running={sender.running} findings={findings} />}
                  {activeTab === 'urls' && (
                    <div className="space-y-6">
                      <TabFindings id="ph-url-findings" title="Link findings" findings={tabFindings.urls ?? []} />
                      <UrlTab r={r} links={links} render={render} />
                    </div>
                  )}
                  {activeTab === 'attachments' && (
                    <div className="space-y-6">
                      <TabFindings id="ph-att-findings" title="Attachment findings" findings={tabFindings.attachments ?? []}
                        empty={attachmentCount ? 'No attachment findings so far. Hash lookups and the VirusTotal scan are listed below.' : undefined} />
                      {attachmentCount > 0 || att.results.length > 0 ? <AttachmentTab att={att} /> : <p className="text-sm text-muted">The message has no attachments.</p>}
                    </div>
                  )}
                  {activeTab === 'domain' && (
                    <div className="space-y-6">
                      <TabFindings id="ph-domain-findings" title="Authentication and infrastructure findings" findings={tabFindings.domain ?? []} />
                      {/* a little extra space between the findings and the IP intelligence / authentication cards */}
                      <div className="pt-4"><HeadersTab r={r} sender={sender} findings={findings} /></div>
                    </div>
                  )}
                  {activeTab === 'content' && (
                    <div className="space-y-6">
                      <ContentPanel a={r.content.analysis} subject={r.content.subject} fallback={r.browserFallback} />
                      <TabFindings id="ph-content-findings" title="Scored content findings" findings={tabFindings.content ?? []} />
                    </div>
                  )}
                  {activeTab === 'evidence' && <EvidenceTab findings={findings} checks={rows} />}
                </div>
              )}
            </div>
            </TabPanel>
          </section>

          {/* ── ANALYST VERDICT (calibration) ── */}
          <AnalystLabel verdict={verdict} parse={r} findings={findings} checks={rows} saveEnabled={historyEnabled} />

          {/* ── ACTION BAR ── */}
          <div className="flex flex-wrap items-center gap-3 rounded-xl border border-line bg-panel/60 px-4 py-2.5">
            {onNewAnalysis && (
              <button type="button" onClick={onNewAnalysis}
                className="inline-flex h-9 items-center gap-2 rounded-lg border border-line2 px-4 text-sm text-fg transition-colors hover:border-teal/50">
                <Icon name="arrow" size={14} className="rotate-180" /> New Analysis
              </button>
            )}
            <button type="button" onClick={() => void openInGraph()} disabled={graphState.busy}
              title="Open the indicators and lookups of this message as an investigation graph. It is saved on this device unless saving is switched off. The subject, body and attachment names are not copied, and links are kept without their query strings."
              className="inline-flex h-9 items-center gap-2 rounded-lg border border-line2 px-4 text-sm text-fg transition-colors hover:border-teal/50 disabled:opacity-60">
              <Icon name="link" size={14} /> {graphState.busy ? 'Opening…' : 'Open in graph'}
            </button>
            {graphState.error && <span role="alert" className="text-xs text-rose">{graphState.error}</span>}
            <div className="ml-auto"><ExportBar report={report} /></div>
          </div>

          {/* ── DISCLAIMER ── */}
          <p className="pb-4 text-center text-xs text-muted">
            {meta.short} Decision support for an analyst, not a guarantee.
          </p>
        </div>
      </div>{/* end main content */}
      </div>{/* end body flex (sidebar + main) */}
    </div>
  );
}

/* ─── threat type and per-area coverage ─── */

/**
 * The threat type named on the overview: only for Suspicious and Malicious, and only when the top area actually scored.
 * A clean result names none (26 Nov review, F-10: every clean sample used to show one).
 */
export function threatTypeOf(verdict: Pick<Verdict, 'label' | 'dimensions'>): string {
  if (verdict.label !== 'suspicious' && verdict.label !== 'malicious') return 'None identified';
  const d = verdict.dimensions.filter((x) => x.active && x.score > 0).sort((a, b) => b.score - a.score)[0];
  if (!d) return 'None identified';
  const m: Record<string, string> = { url: 'Credential Harvesting', attachment: 'Malware Delivery', content: 'Social Engineering', authentication: 'Sender Spoofing', infrastructure: 'Suspicious Infrastructure' };
  return m[d.dimension] ?? 'Phishing';
}

const AREA_NAME: Record<string, string> = { authentication: 'Authentication', infrastructure: 'Sender', url: 'Links', attachment: 'Attachments', content: 'Content' };

/** Coverage per area, so 100% overall cannot hide an attachment that was never inspected ("Attachments: 0 of 1 inspected"). */
export function coverageByArea(verdict: Pick<Verdict, 'dimensions'>, r: ParseStageResult, rows: Pick<CheckRowX, 'id' | 'status'>[]): string[] {
  const out: string[] = [];
  const atts = r.attachments.map((a, i) => ({ a, i })).filter((x) => !x.a.inline);
  for (const d of verdict.dimensions) {
    if (!d.active) continue;
    if (d.dimension === 'attachment' && atts.length) {
      const inspected = atts.filter((x) => rows.some((c) => c.id === `attach.${x.i}.static` && c.status === 'complete')).length;
      out.push(`Attachments: ${inspected} of ${atts.length} inspected`);
    } else out.push(`${AREA_NAME[d.dimension] ?? d.dimension}: ${Math.round(d.coverage * 100)}%`);
  }
  return out;
}

/* ─── small helpers ─── */
function SFieldRow({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="flex items-center justify-between gap-2">
      <span className="text-xs text-muted">{label}</span>
      <span className={`text-xs text-fg text-right ${mono ? 'font-mono' : ''}`}>{value}</span>
    </div>
  );
}

function InputRow({ icon, iconBg, label, value }: { icon: IconName; iconBg: string; label: string; value: string }) {
  return (
    <div className="flex items-center gap-3">
      <div className={`grid size-8 shrink-0 place-items-center rounded-full ${iconBg}`}>
        <Icon name={icon} size={16} />
      </div>
      <div className="min-w-0 flex-1">
        <div className="text-[10px] text-muted">{label}</div>
        <div className="text-xs font-semibold text-fg [overflow-wrap:anywhere]">{value}</div>
      </div>
    </div>
  );
}
