import { useEffect, useMemo, useRef, useState, type DragEvent, type ReactNode } from 'react';
import { PageHeader, LookupForm, Card, KV, Badge, CopyButton, DataTable, ProviderStrip, Empty, Spinner, ErrorBox, type Tone, fmtDate } from '../components/ui';
import { Icon } from '../components/icons';
import { Result } from '../components/Result';
import { NotAvailable } from '../components/NotAvailable';
import { useApi } from '../lib/hooks';
import { api, ApiClientError } from '../lib/api';
import { uploadFile, submitHybrid, uploadBazaar, fmtBytes, MAX_LOCAL_BYTES, MAX_UPLOAD_BYTES } from '../lib/fileApi';
import { navigate, useLocation } from '../lib/router';
import { pushRecent } from '../lib/storage';
import { analyzeFile, type FileAnalysis, type Severity } from '../../shared/fileAnalysis';
import { enrichmentFindings } from '../../shared/fileContent/enrich';
import { contentMarkdown } from '../../shared/fileContent/markdown';
import { mergeContent, NOT_AN_ALL_CLEAR, type ContentStop } from '../../shared/fileContent/score';
import type { ContentFinding } from '../../shared/fileContent/types';
import { safeName } from '../../shared/fileContent/names';
import { browserGraphStore, handOffInvestigation, newInvestigationId, saveInvestigation } from '../lib/graphStore';
import { fileContentInvestigation } from '../lib/fileContentGraph';
import { ContentAnalysis } from './file/ContentAnalysis';
import { QrPanel } from './file/QrPanel';
import { isQrImage, isQrPdf } from '../lib/qr';
import { useContentAnalysis } from './file/useContentAnalysis';
import { StageProgress } from '../components/StageProgress';
import { fileStages, fileReportReady } from './file/fileProgress';
import { vtPlan } from './file/scanPlan';
import type { BazaarUploadResult, FileAnalysisReport, FileReanalyseResult, FileReputation, HybridReport, HybridSubmitResult } from '../../shared/types';

const SEV_TONE: Record<Severity, Tone> = { high: 'bad', medium: 'warn', low: 'info', info: 'neutral' };
const LEVEL: Record<FileAnalysis['level'], { tone: Tone; label: string }> = {
  'no-findings': { tone: 'neutral', label: 'No suspicious traits found' },
  low: { tone: 'info', label: 'Low suspicion' },
  medium: { tone: 'warn', label: 'Suspicious' },
  high: { tone: 'bad', label: 'Highly suspicious' },
};
const POLL_DELAYS_S = [10, 15, 20, 30, 30, 30];

function HashRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className="w-14 text-[11px] uppercase tracking-wider text-muted">{label}</span>
      <code className="break-all font-mono text-xs">{value}</code>
      <CopyButton text={value} />
    </div>
  );
}

function StringList({ title, items }: { title: string; items: string[] }) {
  if (!items.length) return null;
  return (
    <div>
      <p className="mb-1 text-xs text-muted">{title} ({items.length})</p>
      <ul className="max-h-40 space-y-0.5 overflow-auto rounded-lg border border-line bg-bg2 p-2">
        {items.map((s) => <li key={s} className="break-all font-mono text-[11px] text-muted">{s}</li>)}
      </ul>
    </div>
  );
}

function LocalReport({ a }: { a: FileAnalysis }) {
  const lvl = LEVEL[a.level];
  const ordered = [...a.findings].sort((x, y) => ['high', 'medium', 'low', 'info'].indexOf(x.severity) - ['high', 'medium', 'low', 'info'].indexOf(y.severity));
  return (
    <div className="space-y-4">
      <Card>
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-sm break-all">{a.name}</span>
          <Badge tone={lvl.tone}>{lvl.label}</Badge>
          <Badge>{fmtBytes(a.size)}</Badge>
          <Badge title="Detected from the file's contents, not its name">{a.type}</Badge>
        </div>
        <div className="mt-3 space-y-1.5"><HashRow label="SHA-256" value={a.sha256} /><HashRow label="SHA-1" value={a.sha1} /><HashRow label="MD5" value={a.md5} /></div>
        <p className="mt-3 text-[11px] text-faint">
          Static check run in your browser. Entropy {a.entropy.toFixed(2)} / 8
          {a.size > a.analyzedBytes ? `; strings were read from the first ${fmtBytes(a.analyzedBytes)}` : ''}. {NOT_AN_ALL_CLEAR}
        </p>
      </Card>

      <Card title="Findings">
        <ul className="space-y-2">
          {ordered.map((f, i) => (
            <li key={i} className="flex items-start gap-2 text-sm">
              <Badge tone={SEV_TONE[f.severity]}>{f.severity}</Badge>
              <span className="min-w-0 flex-1">
                <span className="font-medium">{f.title}</span>{f.detail && <span className="block text-xs text-muted">{f.detail}</span>}
                {!!(f as ContentFinding).evidence?.length && (
                  <span className="mt-1 block space-y-0.5">{(f as ContentFinding).evidence!.map((e, j) => <span key={j} className="block break-all font-mono text-[11px] text-faint">{e.entry}: {e.excerpt}</span>)}</span>
                )}
              </span>
            </li>
          ))}
        </ul>
      </Card>

      {a.pe && (
        <Card title="Windows executable (PE)">
          <KV mono rows={[
            ['Architecture', `${a.pe.machine}, ${a.pe.bits}-bit${a.pe.isDll ? ', DLL' : ''}`], ['Subsystem', a.pe.subsystem], ['Compile time', a.pe.timestamp],
            ['Entry point (RVA)', `0x${a.pe.entryPoint.toString(16)}`], ['Signature block', a.pe.hasSignature ? 'present (not validated)' : 'none'],
            ['Appended data', a.pe.overlayBytes > 0 ? fmtBytes(a.pe.overlayBytes) : null],
          ]} />
          <div className="mt-4"><DataTable head={['Section', 'Virtual', 'Raw', 'Entropy', 'Flags']} rows={a.pe.sections.map((s) => [
            <span key="n" className="font-mono text-xs">{s.name || '(unnamed)'}</span>, fmtBytes(s.virtualSize), fmtBytes(s.rawSize),
            <span key="e" className={s.entropy > 7.2 ? 'text-amber' : ''}>{s.entropy.toFixed(2)}</span>,
            [s.executable ? 'exec' : '', s.writable ? 'write' : ''].filter(Boolean).join(' + ') || '—',
          ])} /></div>
          {a.pe.suspiciousImports.length > 0 && <div className="mt-4"><p className="mb-1 text-xs text-muted">Notable imported APIs</p><div className="flex flex-wrap gap-1.5">{a.pe.suspiciousImports.map((f) => <Badge key={f} tone="warn">{f}</Badge>)}</div></div>}
          {a.pe.imports.length > 0 && <div className="mt-4"><DataTable head={['Imported DLL', 'Functions']} rows={a.pe.imports.map((i) => [<span key="d" className="font-mono text-xs">{i.dll}</span>, i.functions.length])} /></div>}
        </Card>
      )}

      {a.archive && (
        <Card title={`Archive contents (${a.archive.totalEntries} entr${a.archive.totalEntries === 1 ? 'y' : 'ies'})`}>
          <DataTable head={['Name', 'Size', 'Notes']} rows={a.archive.entries.slice(0, 200).map((e) => [<span key="n" className="break-all font-mono text-xs">{safeName(e.name, 300)}</span>, fmtBytes(e.size), e.encrypted ? <Badge key="x" tone="warn">encrypted</Badge> : '']) } />
          {a.archive.truncated && <p className="mt-2 text-xs text-faint">Showing the first {a.archive.entries.length} entries.</p>}
        </Card>
      )}

      {(a.strings.urls.length + a.strings.ips.length + a.strings.emails.length + a.strings.registryKeys.length + a.strings.suspicious.length) > 0 && (
        <Card title="Interesting strings" action={<span className="text-[11px] text-faint">shown as text, never as links</span>}>
          <div className="grid gap-3 md:grid-cols-2">
            <StringList title="URLs" items={a.strings.urls} />
            <StringList title="IP addresses" items={a.strings.ips} />
            <StringList title="E-mail addresses" items={a.strings.emails} />
            <StringList title="Registry keys" items={a.strings.registryKeys} />
            {a.strings.suspicious.length > 0 && <div className="md:col-span-2"><p className="mb-1 text-xs text-muted">Suspicious keywords</p><div className="flex flex-wrap gap-1.5">{a.strings.suspicious.map((s) => <Badge key={s} tone="warn">{s}</Badge>)}</div></div>}
          </div>
        </Card>
      )}
    </div>
  );
}

function Reputation({ d }: { d: FileReputation }) {
  const vt = d.virustotal;
  const total = vt ? vt.malicious + vt.suspicious + vt.harmless + vt.undetected : 0;
  return (
    <div className="space-y-4">
      <Card>
        <div className="flex flex-wrap items-center gap-2">
          <code className="break-all font-mono text-[13px]">{d.hash}</code><CopyButton text={d.hash} /><Badge>{d.algo.toUpperCase()}</Badge>
          {d.flags.map((f) => <Badge key={f} tone={/malicious|MalwareBazaar|abuser/i.test(f) ? 'bad' : /CIRCL/.test(f) ? 'good' : 'warn'}>{f}</Badge>)}
          {d.flags.length === 0 && <Badge tone="neutral">no source flags this file</Badge>}
        </div>
        <p className="mt-2 text-[11px] text-faint">These results come from a lookup of the hash. Unknown to a source does not mean safe: new or rare malware is often unlisted.</p>
      </Card>

      <div className="grid gap-4 md:grid-cols-2">
        <Card title="Multi-engine verdicts (VirusTotal)" className="md:col-span-2">
          {vt ? (vt.observed ? (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-3">
                <div className={`text-3xl font-bold ${vt.malicious >= 5 ? 'text-rose' : vt.malicious + vt.suspicious > 0 ? 'text-amber' : 'text-green'}`}>{vt.malicious}<span className="text-lg text-muted"> / {total}</span></div>
                <p className="text-sm text-muted">security vendors flagged this file as malicious</p>
              </div>
              <div className="flex flex-wrap gap-1.5">
                <Badge tone={vt.malicious > 0 ? 'bad' : 'good'}>{vt.malicious} malicious</Badge><Badge tone={vt.suspicious > 0 ? 'warn' : 'neutral'}>{vt.suspicious} suspicious</Badge>
                <Badge tone="good">{vt.harmless} harmless</Badge><Badge>{vt.undetected} undetected</Badge>
              </div>
              {(vt.threatLabel || vt.threatNames.length > 0) && (
                <div className="flex flex-wrap items-center gap-1.5 text-sm"><span className="text-muted">Threat label:</span>{vt.threatLabel && <Badge tone="bad">{vt.threatLabel}</Badge>}{vt.threatNames.map((n) => <Badge key={n} tone="warn">{n}</Badge>)}{vt.threatCategories.map((n) => <Badge key={n}>{n}</Badge>)}</div>
              )}
              <KV rows={[['Type', vt.typeDescription], ['Common name', vt.meaningfulName], ['Other names', vt.names.filter((n) => n !== vt.meaningfulName).join(', ') || null], ['Size', vt.size !== null ? fmtBytes(vt.size) : null], ['First seen', fmtDate(vt.firstSeen)], ['Last analysed', fmtDate(vt.lastAnalysis)], ['Submissions', vt.timesSubmitted !== null ? String(vt.timesSubmitted) : null], ['Community score', vt.reputation !== null ? String(vt.reputation) : null], ['Tags', vt.tags.join(', ') || null]]} />
              <a href={vt.link} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-sm text-teal hover:underline">Open in VirusTotal <Icon name="ext" size={13} /></a>
              <p className="text-[11px] text-faint">Detections come from third-party engines and can include false positives. Zero detections does not prove a file is safe.</p>
            </div>
          ) : <p className="text-sm text-muted">VirusTotal has never seen this file. That is not a clean verdict: brand-new or targeted malware is often unknown.</p>
          ) : <NotAvailable providers={d.providers} provider="VirusTotal" secret="VIRUSTOTAL_API_KEY" />}
        </Card>

        <Card title="Malware samples (MalwareBazaar)">
          {d.malwarebazaar ? (d.malwarebazaar.observed ? (
            <div className="space-y-3">
              <div className="flex flex-wrap gap-1.5"><Badge tone="bad">known malware sample</Badge>{d.malwarebazaar.signature && <Badge tone="warn">{d.malwarebazaar.signature}</Badge>}{d.malwarebazaar.tags.map((t) => <Badge key={t}>{t}</Badge>)}</div>
              <KV rows={[['File name', d.malwarebazaar.fileName], ['Type', d.malwarebazaar.fileType], ['First seen', fmtDate(d.malwarebazaar.firstSeen)], ['Reporter', d.malwarebazaar.reporter], ['Delivery', d.malwarebazaar.deliveryMethod], ['Origin', d.malwarebazaar.originCountry], ['ClamAV', d.malwarebazaar.clamav.join(', ') || null]]} />
              <a href={d.malwarebazaar.link} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-sm text-teal hover:underline">Open in MalwareBazaar <Icon name="ext" size={13} /></a>
            </div>
          ) : <p className="text-sm text-muted">Not in MalwareBazaar&apos;s database of reported malware samples. That is not a clean verdict.</p>
          ) : <NotAvailable providers={d.providers} provider="MalwareBazaar" secret="ABUSECH_AUTH_KEY" />}
        </Card>

        <Card title="Known files (CIRCL hashlookup)">
          {d.circl ? (d.circl.known ? (
            <div className="space-y-3">
              <div className="flex flex-wrap gap-1.5"><Badge tone={d.circl.knownMalicious ? 'bad' : 'good'}>{d.circl.knownMalicious ? 'listed as known malicious' : 'known file'}</Badge>{d.circl.trust !== null && <Badge title="Higher means the sources behind this entry are more trusted">trust {d.circl.trust}</Badge>}</div>
              <KV rows={[['File name', d.circl.fileName], ['Size', d.circl.fileSize !== null ? fmtBytes(d.circl.fileSize) : null], ['Sources', d.circl.sources.join(', ') || null]]} />
              <p className="text-[11px] text-faint">Known-file lists (such as NIST NSRL) mostly contain legitimate software, so a hit usually means a common, benign file. They are not a guarantee.</p>
            </div>
          ) : <p className="text-sm text-muted">Not in the known-file lists. That is normal for documents and anything unusual.</p>
          ) : <p className="text-sm text-amber">CIRCL hashlookup did not answer. Try again shortly.</p>}
        </Card>

        <Card title="Sandbox verdict (Hybrid Analysis)" className="md:col-span-2">
          {d.hybrid ? (d.hybrid.observed ? (
            <div className="space-y-3">
              <div className="flex flex-wrap gap-1.5">
                {d.hybrid.verdict && <Badge tone={/malicious/i.test(d.hybrid.verdict) && !/no specific/i.test(d.hybrid.verdict) ? 'bad' : /suspicious/i.test(d.hybrid.verdict) ? 'warn' : 'neutral'}>{d.hybrid.verdict}</Badge>}
                {d.hybrid.threatScore !== null && <Badge tone={d.hybrid.threatScore >= 70 ? 'bad' : d.hybrid.threatScore >= 30 ? 'warn' : 'good'}>threat score {d.hybrid.threatScore}/100</Badge>}
                {d.hybrid.avDetect !== null && <Badge>AV detection {d.hybrid.avDetect}%</Badge>}
              </div>
              <KV rows={[['Family', d.hybrid.family], ['Type', d.hybrid.fileType]]} />
              <a href={d.hybrid.link} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-sm text-teal hover:underline">Open in Hybrid Analysis <Icon name="ext" size={13} /></a>
            </div>
          ) : <p className="text-sm text-muted">Hybrid Analysis has no report for this file.</p>
          ) : <NotAvailable providers={d.providers} provider="Hybrid Analysis" secret="HYBRID_ANALYSIS_API_KEY" />}
        </Card>
      </div>
      <ProviderStrip providers={d.providers} />
    </div>
  );
}

const HYBRID_POLL_S = [60, 60, 90, 120, 120, 180, 240];
const isAbort = (e: unknown) => e instanceof DOMException && e.name === 'AbortError';
const asErr = (e: unknown, fallback: string) => (e instanceof ApiClientError ? e : new ApiClientError(fallback, 'UNKNOWN', 0));
const wait = (ms: number, signal: AbortSignal) => new Promise<void>((resolve, reject) => {
  const t = setTimeout(resolve, ms);
  signal.addEventListener('abort', () => { clearTimeout(t); reject(new DOMException('Aborted', 'AbortError')); }, { once: true });
});

/** VirusTotal: uploads an unknown file, re-analyses a copy whose last scan is over a month old, else keeps the recent result. */
function VtScan({ file, rep }: { file: File | null; rep: FileReputation }) {
  const plan = useMemo(() => vtPlan(rep, file, MAX_UPLOAD_BYTES, Date.now()), [rep, file]);
  const [analysisId, setAnalysisId] = useState<string | null>(null);
  const [report, setReport] = useState<FileAnalysisReport | null>(null);
  const [error, setError] = useState<ApiClientError | null>(null);
  const [paused, setPaused] = useState(false);
  const [checking, setChecking] = useState(false);

  useEffect(() => {
    if (plan.kind !== 'upload' && plan.kind !== 'reanalyse') return;
    const c = new AbortController();
    void (async () => {
      let id: string;
      try {
        id = plan.kind === 'upload'
          ? (await uploadFile(file!, c.signal)).analysisId
          : (await api<FileReanalyseResult>('/api/file/reanalyse', { method: 'POST', body: { hash: rep.hash }, signal: c.signal })).data.analysisId;
      } catch (e) { if (!isAbort(e)) setError(asErr(e, plan.kind === 'upload' ? 'The upload to VirusTotal failed.' : 'VirusTotal could not start the re-analysis.')); return; }
      setAnalysisId(id);
      // Back off between polls: every poll spends one request of the site-wide VirusTotal quota (4/min on the free tier).
      try {
        for (const d of POLL_DELAYS_S) {
          await wait(d * 1000, c.signal);
          try {
            const r = (await api<FileAnalysisReport>('/api/file/analysis', { params: { id }, signal: c.signal })).data;
            setReport(r); setError(null);
            if (r.status === 'completed') return;
          } catch (e) { if (isAbort(e)) throw e; setError(asErr(e, 'Could not fetch the scan result.')); }
        }
        setPaused(true);
      } catch { /* aborted: the page moved on */ }
    })();
    return () => c.abort();
  }, [plan.kind]); // eslint-disable-line react-hooks/exhaustive-deps

  const checkNow = async () => {
    if (!analysisId) return;
    setChecking(true);
    try { setReport((await api<FileAnalysisReport>('/api/file/analysis', { params: { id: analysisId } })).data); setError(null); }
    catch (e) { setError(asErr(e, 'Could not fetch the scan result.')); }
    finally { setChecking(false); }
  };

  const s = report?.stats;
  const title = plan.kind === 'reanalyse' ? 'VirusTotal re-analysis' : 'VirusTotal scan';
  if (plan.kind === 'recent') return <Card title={title}><p className="text-sm text-muted">VirusTotal last analysed this file on {fmtDate(plan.lastAnalysis)}, within the last month, so that result (above) is used and the file was not sent again.</p></Card>;
  if (plan.kind === 'unavailable') return <Card title={title}><p className="text-sm text-amber">Not scanned: {plan.why}.</p></Card>;
  if (plan.kind === 'no-file') return <Card title={title}><p className="text-sm text-muted">VirusTotal has never seen this file. Drop the file itself above to upload it for a scan.</p></Card>;
  if (plan.kind === 'too-big') return <Card title={title}><p className="text-sm text-amber">Not uploaded: this file is {fmtBytes(file!.size)}, over the {fmtBytes(MAX_UPLOAD_BYTES)} upload limit. The hash lookup above still applies.</p></Card>;
  return (
    <Card title={title}>
      <div className="space-y-3">
        <p className="text-sm text-muted">
          {plan.kind === 'upload' ? 'VirusTotal had never seen this file, so it was uploaded for a fresh multi-engine scan.' : `VirusTotal's last analysis of this file is from ${plan.lastAnalysis ? fmtDate(plan.lastAnalysis) : 'an unknown date'}, over a month ago, so it was asked to scan its copy again.`}
          {' '}{!analysisId && !error ? (plan.kind === 'upload' ? 'Uploading…' : 'Starting…') : report?.status === 'completed' ? 'Scan complete.' : analysisId ? 'Waiting for VirusTotal to finish. This usually takes under a minute.' : ''}
        </p>
        {analysisId && report?.status !== 'completed' && (
          <div className="flex flex-wrap items-center gap-3">
            <Spinner label={report ? `Scan ${report.status}` : 'Queued'} />
            {paused && <span className="text-xs text-amber">Still running. Auto-checking has paused to protect the shared quota.</span>}
            <button onClick={() => void checkNow()} disabled={checking} className="text-sm text-teal hover:underline disabled:opacity-50">Check now</button>
          </div>
        )}
        {!analysisId && !error && <Spinner label={plan.kind === 'upload' ? 'Uploading' : 'Starting'} />}
        {error && <ErrorBox error={error} />}
        {report?.status === 'completed' && s && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-3">
              <div className={`text-3xl font-bold ${s.malicious >= 5 ? 'text-rose' : s.malicious + s.suspicious > 0 ? 'text-amber' : 'text-green'}`}>{s.malicious}<span className="text-lg text-muted"> / {s.total}</span></div>
              <p className="text-sm text-muted">security vendors flagged this file as malicious</p>
            </div>
            <div className="flex flex-wrap gap-1.5"><Badge tone={s.malicious > 0 ? 'bad' : 'good'}>{s.malicious} malicious</Badge><Badge tone={s.suspicious > 0 ? 'warn' : 'neutral'}>{s.suspicious} suspicious</Badge><Badge tone="good">{s.harmless} harmless</Badge><Badge>{s.undetected} undetected</Badge></div>
            {report.detections.length > 0 && <DataTable head={['Engine', 'Result']} rows={report.detections.map((x) => [x.engine, <span key="r" className="font-mono text-xs">{x.result ?? x.category}</span>])} />}
            {report.link && <a href={report.link} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-sm text-teal hover:underline">Open full report in VirusTotal <Icon name="ext" size={13} /></a>}
            <p className="text-[11px] text-faint">A clean scan does not prove a file is safe, and a few detections on an otherwise unknown file can be false positives.</p>
          </div>
        )}
      </div>
    </Card>
  );
}

/** Hybrid Analysis: submits the file to the sandbox and polls until the run finishes (several minutes). */
function HybridScan({ file }: { file: File }) {
  const [job, setJob] = useState<HybridSubmitResult | null>(null);
  const [report, setReport] = useState<HybridReport | null>(null);
  const [error, setError] = useState<ApiClientError | null>(null);
  const [paused, setPaused] = useState(false);
  const [checking, setChecking] = useState(false);

  useEffect(() => {
    if (file.size > MAX_UPLOAD_BYTES) return;
    const c = new AbortController();
    void (async () => {
      let j: HybridSubmitResult;
      try { j = await submitHybrid(file, c.signal); } catch (e) { if (!isAbort(e)) setError(asErr(e, 'The submission to Hybrid Analysis failed.')); return; }
      setJob(j);
      try {
        for (const d of HYBRID_POLL_S) {
          await wait(d * 1000, c.signal);
          try {
            const r = (await api<HybridReport>('/api/file/hybrid/report', { params: { id: j.jobId }, signal: c.signal })).data;
            setReport(r); setError(null);
            if (r.state === 'completed' || r.state === 'error') return;
          } catch (e) { if (isAbort(e)) throw e; setError(asErr(e, 'Could not fetch the sandbox result.')); }
        }
        setPaused(true);
      } catch { /* aborted */ }
    })();
    return () => c.abort();
  }, [file]);

  const checkNow = async () => {
    if (!job) return;
    setChecking(true);
    try { setReport((await api<HybridReport>('/api/file/hybrid/report', { params: { id: job.jobId } })).data); setError(null); }
    catch (e) { setError(asErr(e, 'Could not fetch the sandbox result.')); }
    finally { setChecking(false); }
  };

  const title = 'Hybrid Analysis sandbox';
  if (file.size > MAX_UPLOAD_BYTES) return <Card title={title}><p className="text-sm text-amber">Not submitted: this file is {fmtBytes(file.size)}, over the {fmtBytes(MAX_UPLOAD_BYTES)} upload limit.</p></Card>;
  const done = report?.state === 'completed';
  const link = report?.link ?? job?.link ?? null;
  const verdictTone: Tone = /malicious/i.test(report?.verdict ?? '') ? 'bad' : /suspicious/i.test(report?.verdict ?? '') ? 'warn' : /no specific threat|whitelisted|no verdict/i.test(report?.verdict ?? '') ? 'neutral' : 'info';
  return (
    <Card title={title}>
      <div className="space-y-3">
        <p className="text-sm text-muted">The file was submitted to the Hybrid Analysis sandbox (Windows 10 64-bit), which runs it and records what it does. A run usually takes several minutes.</p>
        {!job && !error && <Spinner label="Submitting" />}
        {job && !done && report?.state !== 'error' && (
          <div className="flex flex-wrap items-center gap-3">
            <Spinner label={report ? `Sandbox run ${report.state}` : 'Queued'} />
            {paused && <span className="text-xs text-amber">Still running. Auto-checking has paused to protect the shared quota.</span>}
            <button onClick={() => void checkNow()} disabled={checking} className="text-sm text-teal hover:underline disabled:opacity-50">Check now</button>
          </div>
        )}
        {report?.state === 'error' && <p className="text-sm text-amber">The sandbox run failed: {report.error}</p>}
        {error && <ErrorBox error={error} />}
        {done && report && (
          <div className="flex flex-wrap gap-1.5">
            <Badge tone={verdictTone}>{report.verdict ?? 'no verdict'}</Badge>
            {report.threatScore !== null && <Badge tone={report.threatScore >= 70 ? 'bad' : report.threatScore >= 30 ? 'warn' : 'neutral'}>threat score {report.threatScore}/100</Badge>}
            {report.avDetect !== null && <Badge>AV detection {report.avDetect}%</Badge>}
            {report.family && <Badge tone="bad">{report.family}</Badge>}
            {report.environment && <Badge>{report.environment}</Badge>}
          </div>
        )}
        {link && <a href={link} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-sm text-teal hover:underline">Open in Hybrid Analysis <Icon name="ext" size={13} /></a>}
      </div>
    </Card>
  );
}

/** MalwareBazaar: uploads the file once; the answer is immediate (inserted, or already known). */
function BazaarUpload({ file }: { file: File }) {
  const [res, setRes] = useState<BazaarUploadResult | null>(null);
  const [error, setError] = useState<ApiClientError | null>(null);
  useEffect(() => {
    if (file.size > MAX_UPLOAD_BYTES) return;
    const c = new AbortController();
    uploadBazaar(file, c.signal).then(setRes, (e) => { if (!isAbort(e)) setError(asErr(e, 'The upload to MalwareBazaar failed.')); });
    return () => c.abort();
  }, [file]);
  const title = 'MalwareBazaar upload';
  if (file.size > MAX_UPLOAD_BYTES) return <Card title={title}><p className="text-sm text-amber">Not uploaded: this file is {fmtBytes(file.size)}, over the {fmtBytes(MAX_UPLOAD_BYTES)} upload limit.</p></Card>;
  return (
    <Card title={title}>
      <div className="space-y-3">
        {!res && !error && <Spinner label="Uploading" />}
        {error && <ErrorBox error={error} />}
        {res && <p className="text-sm text-muted">{res.status === 'inserted' ? 'Uploaded: MalwareBazaar added this file as a new sample.' : 'MalwareBazaar already had this file, so it was not added again.'} It is listed publicly as a malware sample.</p>}
        {res && <a href={res.link} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-sm text-teal hover:underline">Open in MalwareBazaar <Icon name="ext" size={13} /></a>}
      </div>
    </Card>
  );
}

export default function FilePage() {
  const { params } = useLocation();
  const hash = (params.get('hash') ?? '').trim().toLowerCase();
  const [local, setLocal] = useState<FileAnalysis | null>(null);
  const [localErr, setLocalErr] = useState<string | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [dragging, setDragging] = useState(false);
  const fileRef = useRef<File | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const rep = useApi<FileReputation>('/api/file/hash', hash ? { hash } : null);
  const content = useContentAnalysis();
  const [contentNote, setContentNote] = useState<string | null>(null);
  const [redactTokens, setRedactTokens] = useState(true);

  // A hash that does not belong to the loaded file (typed in, or back/forward) drops the stale local report and file handle.
  useEffect(() => {
    if (local && hash && ![local.sha256, local.sha1, local.md5].includes(hash)) { setLocal(null); fileRef.current = null; content.reset(); setContentNote(null); }
  }, [hash]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (rep.data) pushRecent({ label: rep.data.hash.slice(0, 16) + '…', to: `/file?hash=${rep.data.hash}`, kind: 'Hash' });
  }, [rep.data?.hash]); // eslint-disable-line react-hooks/exhaustive-deps

  async function handleFile(f: File | undefined) {
    if (!f) return;
    setLocalErr(null); setLocal(null); fileRef.current = null; content.reset(); setContentNote(null);
    if (f.size > MAX_LOCAL_BYTES) { setLocalErr(`${f.name} is ${fmtBytes(f.size)}. Files over ${fmtBytes(MAX_LOCAL_BYTES)} cannot be analysed in the browser. Compute its SHA-256 locally and paste the hash below instead.`); return; }
    setAnalyzing(true);
    try {
      const bytes = new Uint8Array(await f.arrayBuffer());
      await new Promise((r) => setTimeout(r, 0)); // let the spinner paint before the synchronous scan
      const a = await analyzeFile(bytes, f.name);
      fileRef.current = f; setLocal(a);
      // runs in a Web Worker (the uploads to the scanning services start once the report is shown). The bytes read above are transferred to it, so the page does not
      // hold a second copy of a large file (they are not used here after this point)
      void content.start(f, bytes);
      navigate(`/file?hash=${a.sha256}`);
    } catch {
      setLocalErr('Could not read that file. It may have been moved or is too large for this browser to load.');
    } finally { setAnalyzing(false); if (input.current) input.current.value = ''; }
  }
  const onDrop = (e: DragEvent) => { e.preventDefault(); setDragging(false); void handleFile(e.dataTransfer.files?.[0]); };

  const report = content.state.status === 'done' ? content.state.report : null;
  const extra = useMemo(() => enrichmentFindings(content.pipe.urls, content.pipe.hashes), [content.pipe.urls, content.pipe.hashes]);
  const stopped: ContentStop | null = content.state.status === 'failed' ? 'failed' : content.state.status === 'unavailable' ? 'unavailable' : content.state.status === 'stopped' ? (content.state.reason === 'timeout' ? 'timeout' : 'cancelled') : null;
  const merged = useMemo(() => (local ? mergeContent(local, report, extra, stopped) : null), [local, report, extra, stopped]);
  const view: FileAnalysis | null = local && merged ? { ...local, findings: merged.findings, score: merged.score, level: merged.level } : null;

  const openGraph = async () => {
    if (!report) return;
    const now = Date.now();
    const inv = fileContentInvestigation(report, content.pipe.urls, now, newInvestigationId(now), { redact: redactTokens });
    handOffInvestigation(inv);
    const stored = await saveInvestigation(inv, { store: browserGraphStore });
    setContentNote(stored ? null : 'Opened in memory only (saving investigations is off or unavailable).');
    navigate(`/investigate/${encodeURIComponent(inv.id)}`);
  };
  const copyMarkdown = async () => {
    if (!report) return;
    const notes: Record<string, string> = {};
    for (const r of content.pipe.urls) if (r.lookup.status === 'done') notes[r.record.url] = `${r.lookup.result.verdict}; capture: ${r.capture.status === 'done' ? r.capture.result.status : r.capture.status}`;
    try { await navigator.clipboard.writeText(contentMarkdown(report, notes, { redact: redactTokens })); setContentNote(`Markdown summary copied (derived findings, defanged${redactTokens ? ', tokens redacted' : ''}; no file contents).`); } catch { setContentNote('The clipboard is not available.'); }
  };

  // A dropped file's report is shown only when every stage has ended: the static check, the content analysis (and the
  // translation of foreign wording), the automatic link lookups, rendered-page captures and embedded-file hash lookups,
  // and the file's own hash reputation. Once shown, later manual lookups update it in place.
  const [readyFor, setReadyFor] = useState<FileAnalysis | null>(null);
  const progress = { content: content.state, wording: content.wording, pipe: content.pipe, rep: rep.status };
  const allDone = !!local && fileReportReady(progress);
  useEffect(() => { if (allDone && readyFor !== local) setReadyFor(local); }, [allDone, local]); // eslint-disable-line react-hooks/exhaustive-deps
  const showFileReport = !!local && readyFor === local;

  // Scans start once the report is shown, so they do not compete with the content analysis's paced lookups.
  // The file is sent only when it is the one this hash came from (a typed hash clears it above).
  const scanFile = local && fileRef.current ? fileRef.current : null;
  const scanSection = (d: FileReputation): ReactNode => (
    <div key={d.hash} className="space-y-4">
      <VtScan file={scanFile} rep={d} />
      {scanFile && <HybridScan file={scanFile} />}
      {scanFile && <BazaarUpload file={scanFile} />}
    </div>
  );

  return (
    <div className="max-w-5xl">
      <PageHeader icon="file" title="File Analysis" blurb="Triage a file in your browser, read what is inside documents, archives and scripts (macros, links, forms, embedded files), then upload it to VirusTotal, the Hybrid Analysis sandbox and MalwareBazaar for scanning, and check its hashes and links against those and other sources." badge={<Badge tone="warn">file is uploaded to 3 services</Badge>} />

      <div
        onDragOver={(e: DragEvent) => { e.preventDefault(); setDragging(true); }} onDragLeave={() => setDragging(false)} onDrop={onDrop}
        className={`mb-4 rounded-xl border-2 border-dashed p-6 text-center transition ${dragging ? 'border-teal bg-teal/10' : 'border-line2 bg-panel/60'}`}
      >
        <Icon name="file" size={28} className="mx-auto text-teal" />
        <p className="mt-2 text-sm">Drop a file here, or</p>
        <button type="button" onClick={() => input.current?.click()} disabled={analyzing} className="mt-2 inline-flex h-10 items-center gap-2 rounded-lg bg-teal px-4 text-sm font-semibold text-[#04202a] hover:brightness-110 disabled:opacity-50"><Icon name="search" size={15} strokeWidth={2.4} /> Choose a file</button>
        <input ref={input} type="file" className="sr-only" aria-label="Choose a file to analyse" onChange={(e) => void handleFile(e.target.files?.[0])} />
        <p className="mt-3 text-xs text-faint">Analysed in memory in your browser (up to {fmtBytes(MAX_LOCAL_BYTES)}), including the inside of documents, archives and scripts. The file itself (up to {fmtBytes(MAX_UPLOAD_BYTES)}) is then uploaded automatically to VirusTotal, the Hybrid Analysis sandbox and MalwareBazaar. When VirusTotal already holds the file, it is asked to scan it again only if its last analysis is over a month old. Links found inside are sent to the URL lookups and up to three are opened in a remote browser, hashes of embedded files go to the hash lookups, and wording in another language is sent as text to Azure Translator.</p>
        <p className="mt-2 text-xs text-amber">All three services make uploaded files available to other researchers, and MalwareBazaar publishes every upload as a malware sample. Do not drop internal, personal or confidential files.</p>        {analyzing && <div className="mt-3 flex justify-center"><Spinner label="Analysing" /></div>}
        {localErr && <p role="alert" className="mt-3 text-sm text-rose">{localErr}</p>}
      </div>

      <LookupForm
        fields={[{ name: 'hash', label: 'Or look up a file hash (MD5, SHA-1 or SHA-256)', placeholder: 'e.g. 44d88612fea8a8f36de82e1278abb02f', mono: true }]}
        values={{ hash }} busy={rep.status === 'loading'}
        onSubmit={(v) => navigate(v.hash.trim() ? `/file?hash=${encodeURIComponent(v.hash.trim())}` : '/file')}
      />

      {local && !showFileReport && (
        <div className="mb-4">
          <StageProgress
            title="Analysing the file. The report appears when every check has finished"
            stages={fileStages(progress)}
            action={content.state.status === 'running' ? <button type="button" onClick={content.stop} className="rounded-md border border-line2 px-2 py-1 text-xs text-muted hover:text-fg">Stop the content analysis</button> : undefined}
          />
        </div>
      )}
      {view && showFileReport && <div className="mb-4"><LocalReport a={view} /></div>}
      {local && showFileReport && fileRef.current && (isQrImage(fileRef.current) || isQrPdf(fileRef.current)) && <div className="mb-4"><QrPanel key={local.sha256} file={fileRef.current} /></div>}
      {local && showFileReport && (
        <div className="mb-4">
          <ContentAnalysis
            state={content.state} pipe={content.pipe} findings={merged?.contentFindings ?? []} note={contentNote}
            translating={content.wording.status === 'running' ? `Translating the ${content.wording.language} wording so the wording rules can read it (only the extracted text is sent, never the file)` : null}
            onCancel={content.stop}
            onLookupUrl={(u) => void content.pipeline.lookupUrl(u)} onCaptureUrl={(u) => void content.pipeline.captureUrl(u)} onLookupHash={(h) => void content.pipeline.lookupHash(h)}
            onOpenGraph={() => void openGraph()} onCopyMarkdown={() => void copyMarkdown()}
            redact={redactTokens} onRedactChange={setRedactTokens}
          />
        </div>
      )}

      {(!local || showFileReport) && <Result state={rep} idle={local ? null : <Empty>Choose a file to analyse it and upload it to VirusTotal, Hybrid Analysis and MalwareBazaar, or paste a hash to look up only the hash.</Empty>}>
        {(d) => (
          <div className="space-y-4">
            <Reputation d={d} />
            {scanSection(d)}
          </div>
        )}
      </Result>}
    </div>
  );
}
