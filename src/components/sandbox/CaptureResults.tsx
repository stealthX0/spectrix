/**
 * What one sandbox capture found. Used by both URL Intelligence (automatic capture) and the URL Sandbox (first load and
 * end-of-session re-analysis), so the three show the same findings. Every captured value is rendered as text (React
 * escapes it); nothing is a link. Security-header grades, the rendered-DOM hash and the script inventory are not shown.
 */
import { Badge, DataTable, ProviderStrip } from '../ui';
import { Icon } from '../icons';
import { defang } from '../../../shared/domain';
import type { SandboxCaptureResult } from '../../../shared/pageCapture';
import { techniqueOf } from '../../../shared/pageAnalysis';
import { validCombination } from '../../../shared/conclusive';
import type { Combination, UrlSignal } from '../../../shared/types';
import { CLEAN_IS_NOT_SAFE, Indicator, PageFinding, SEV_TONE, Section } from './common';

/** How much of the visible text "What the page says" shows (the analysis read up to 32,000 characters). */
export const PAGE_TEXT_SHOWN = 6000;

/**
 * The conclusive tier's result (shared/pageConclusive.ts): "Conclusive: <technique>" with every signal (A to C) and its
 * evidence, or "Not conclusive" with the missing signals. Defanged plain text; nothing is a link.
 */
export function CombinationBlock({ c, confidence }: { c: Combination; confidence?: UrlSignal['confidence'] }) {
  return (
    <div role="group" aria-label={c.conclusive ? 'Conclusive combination' : 'Partial combination'} className={`mt-2 rounded-md border p-2 ${c.conclusive ? 'border-rose/60 bg-rose/15' : 'border-amber/40 bg-amber/10'}`}>
      <p className="flex flex-wrap items-center gap-2 text-sm">
        <Badge tone={c.conclusive ? 'bad' : 'warn'}>{c.conclusive ? 'malicious' : 'not conclusive'}</Badge>
        <span className="font-semibold">{c.conclusive ? `Conclusive: ${c.name}` : `Not conclusive: ${c.name} (missing ${c.missing.join(', ')})`}</span>
      </p>
      <p className="mt-0.5 text-[13px] text-muted">{c.conclusive
        ? 'Every required signal matched on the same page. This verdict comes from page evidence, not from a threat feed.'
        : 'Only some of the required signals matched, so the page stays at the ordinary, capped findings.'}</p>
      <ul className="mt-1 space-y-0.5">
        {c.signals.map((x) => (
          <li key={x.key} className="break-words text-[12px]">
            <span className={x.matched ? 'text-rose' : 'text-faint'}>{x.key} {x.matched ? '✓' : '✗ missing'}</span> <span>{x.label}</span>
            {x.matched && x.evidence && <span className="block break-all font-mono text-[11px] text-faint">{defang(x.evidence)}</span>}
          </li>
        ))}
      </ul>
      {confidence && <p className="mt-1 text-[11px] text-faint">Sandbox capture · {confidence} confidence</p>}
    </div>
  );
}

/**
 * True for a finding the "Attack technique" block shows in full (a named technique, or a conclusive or partial
 * combination). The page-findings list leaves these out, so one finding is never shown twice.
 */
export const inTechniqueBlock = (s: UrlSignal): boolean => !!techniqueOf(s) || !!(s.combination && validCombination(s.combination));

/** "Attack technique detected": each named technique with severity, one line and its evidence, as defanged plain text. */
export function TechniqueBlock({ signals }: { signals: UrlSignal[] }) {
  const hits = signals.map((s) => ({ s, name: techniqueOf(s) })).filter((x): x is { s: UrlSignal; name: string } => !!x.name);
  const combos = signals.map((s) => ({ s, c: s.combination ? validCombination(s.combination) : null })).filter((x): x is { s: UrlSignal; c: Combination } => !!x.c).sort((a, b) => Number(b.c.conclusive) - Number(a.c.conclusive));
  const conclusive = combos.filter((x) => x.c.conclusive);
  return (
    <div role="region" aria-label="Attack technique" className={`rounded-lg border p-3 ${hits.length || conclusive.length ? 'border-rose/40 bg-rose/10' : 'border-line bg-bg2/40'}`}>
      <h4 className="text-sm font-semibold">{hits.length || conclusive.length ? `Attack technique detected (${hits.length + conclusive.length})` : 'No known technique matched'}</h4>
      {combos.map(({ s, c }) => <CombinationBlock key={`${c.technique}-${c.conclusive}`} c={c} confidence={s.confidence} />)}
      {hits.length ? (
        <ul className="mt-2 space-y-2">
          {hits.map(({ s, name }) => (
            <li key={s.id} className="text-sm">
              <span className="flex flex-wrap items-center gap-2"><Badge tone={SEV_TONE[s.severity]}>{s.severity}</Badge><span className="font-medium">{name}</span></span>
              <p className="mt-0.5 break-words text-[13px] text-muted">{s.title}</p>
              {s.detail && <p className="mt-0.5 break-words text-[13px] text-muted">{s.detail}</p>}
              {!!s.evidence?.length && <ul className="mt-1 space-y-0.5">{s.evidence.map((e, i) => <li key={i} className="break-all font-mono text-[11px] text-faint">{defang(e)}</li>)}</ul>}
              {s.confidence && <p className="mt-1 text-[11px] text-faint">Sandbox capture · {s.confidence} confidence</p>}
            </li>
          ))}
        </ul>
      ) : conclusive.length ? null : <p className="mt-1 text-xs text-muted">None of the named techniques (OAuth consent, device code, redirect abuse, ConsentFix, CoPhish, cloned Microsoft sign-in, fake CAPTCHA, lures, exfiltration to chat bots, wallet drainers, skimmers, webmail kits, browser-in-the-browser, HTML smuggling, scareware) matched. That is not an all-clear.</p>}
    </div>
  );
}

/** Under the screenshot when the page looks gated or cloaked: what the browser saw may not be what a victim sees. */
export const GATED_HINT = 'The page may hide its real content from automated browsers; open it in the URL Sandbox live view to interact.';

export function CaptureResults({ result }: { result: SandboxCaptureResult }) {
  const c = result.capture;
  if (!c) return null;
  const findings = result.signals.filter((s) => s.severity !== 'info');
  const notes = result.signals.filter((s) => s.severity === 'info');
  const otherHosts = c.hosts.filter((h) => h !== c.finalHost);
  const rest = result.signals.filter((s) => !inTechniqueBlock(s));
  const above = result.signals.length - rest.length;
  return (
    <div className="space-y-5">
      <div className="grid gap-4 md:grid-cols-[minmax(0,1fr)_320px]">
        <Section title={`Page findings (${findings.length}${notes.length ? ` + ${notes.length} notes` : ''})`} note={CLEAN_IS_NOT_SAFE}>
          <TechniqueBlock signals={result.signals} />
          {rest.length
            ? <>
                {above > 0 && <h4 className="pt-1 text-sm font-semibold">Other findings ({rest.length})</h4>}
                <ul className="space-y-2">{rest.map((s) => <PageFinding key={s.id} s={s} />)}</ul>
              </>
            : above > 0 ? null : <p className="flex items-center gap-2 text-sm text-muted"><Icon name="info" /> The page rules found nothing. That is not an all-clear.</p>}
        </Section>
        <Section title="Screenshot">
          {result.screenshot
            ? <figure className="space-y-1"><img src={result.screenshot.dataUri} alt="Screenshot of the page in the sandbox browser" className="w-full rounded-lg border border-line" /><figcaption className="text-xs text-faint">{result.screenshot.width}×{result.screenshot.height} · {Math.round(result.screenshot.bytes / 1024)} KB · taken by the remote browser</figcaption></figure>
            : <p className="text-sm text-amber">No screenshot: {result.providers.find((p) => p.name === 'Screenshot')?.error ?? 'not returned'}.</p>}
          {result.signals.some((s) => s.id === 'sandbox-gated') && <p role="note" className="mt-2 rounded-md border border-amber/40 bg-amber/10 p-2 text-xs text-amber">{GATED_HINT}</p>}
        </Section>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <Section title="Destination">
          <dl className="space-y-1.5 text-sm">
            <div><dt className="text-xs text-faint">Final URL</dt><dd>{c.finalUrl ? <Indicator value={c.finalUrl} /> : 'unknown'}</dd></div>
            <div><dt className="text-xs text-faint">HTTP status</dt><dd>{c.status ?? 'unknown'}</dd></div>
            <div><dt className="text-xs text-faint">Title</dt><dd className="break-words">{c.title || 'none'}</dd></div>
            {c.cookies.length > 0 && <div><dt className="text-xs text-faint">Cookies set (names only)</dt><dd className="font-mono text-xs">{c.cookies.map((k) => `${k.name}${k.secure ? '' : ' (no Secure)'}${k.httpOnly ? '' : ' (no HttpOnly)'}`).join(', ')}</dd></div>}
            {c.favicon?.sha256 && <div><dt className="text-xs text-faint">Favicon SHA-256 (the favicon itself is never loaded here)</dt><dd className="break-all font-mono text-xs">{c.favicon.sha256}</dd></div>}
          </dl>
        </Section>
        <Section title="Redirect chain seen by the browser">
          <ol className="space-y-1">{c.documents.map((d, i) => <li key={i} className="flex items-start gap-2"><Badge tone={d.status !== null && d.status >= 300 && d.status < 400 ? 'info' : 'neutral'}>{d.status ?? '?'}</Badge><Indicator value={d.url} /></li>)}</ol>
          {c.metaRefresh && <p className="text-xs text-amber">Meta refresh after {c.metaRefresh.seconds}s{c.metaRefresh.url ? ` to ${defang(c.metaRefresh.url)}` : ''}</p>}
        </Section>
      </div>

      <Section title={`Forms (${c.forms.length})`} note="Structure only. Field values are never read.">
        <DataTable
          head={['Posts to', 'Method', 'Asks for', 'Inputs', 'Hidden fields']}
          rows={c.forms.map((f) => [
            f.real ? (f.actionUrl ? <Indicator key="a" value={f.actionUrl} max={60} /> : <Badge tone="warn">scripted / unreadable</Badge>) : <Badge tone="warn">no form (script)</Badge>,
            f.method.toUpperCase(),
            <span key="k" className="flex flex-wrap gap-1">{f.hasPassword && <Badge tone="bad">password</Badge>}{f.hasCard && <Badge tone="bad">card</Badge>}{f.hasOtp && <Badge tone="warn">one-time code</Badge>}{f.crossSite && <Badge tone="bad">other site</Badge>}</span>,
            <span key="i" className="font-mono text-xs">{f.inputs.map((i) => `${i.type}${i.name ? `:${i.name}` : ''}`).join(', ')}</span>,
            <span key="h" className="font-mono text-xs">{f.hiddenNames.join(', ')}</span>,
          ])}
          empty="No forms."
        />
      </Section>

      <Section title={`Contacted hosts (${otherHosts.length} besides the page)`} note="Requests the remote browser made while loading the page.">
        <ul className="max-h-64 space-y-1 overflow-auto">{otherHosts.map((h) => <li key={h}><Indicator value={h} /></li>)}</ul>
      </Section>

      <details className="text-xs">
        <summary className="cursor-pointer text-muted">What the page says{c.text ? ` (${c.text.length > PAGE_TEXT_SHOWN ? `first ${PAGE_TEXT_SHOWN} of ${c.text.length}` : c.text.length} characters, the text the rules analysed)` : ''}</summary>
        {c.text
          ? <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-line bg-bg2 p-3 font-mono text-[11px] text-muted">{c.text.slice(0, PAGE_TEXT_SHOWN)}</pre>
          : <p className="mt-2 text-faint">Not kept for this capture (the end-of-session re-analysis drops the text, because the page may echo what was typed in the live view).</p>}
        <p className="mt-1 text-faint">Hostile content from the page, shown as plain text. Nothing here is rendered, run or linked.</p>
      </details>
      {result.translation && result.translation.status !== 'not_needed' && (
        result.translation.status === 'translated' && result.translation.text
          ? <details className="text-xs">
              <summary className="cursor-pointer text-muted">{`Machine translation from ${result.translation.language.name} (the English text the wording rules read)`}</summary>
              <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-line bg-bg2 p-3 font-mono text-[11px] text-muted">{result.translation.text.slice(0, PAGE_TEXT_SHOWN)}</pre>
              <p className="mt-1 text-faint">{result.translation.detail}</p>
            </details>
          : <p role="status" className="rounded-lg border border-amber/40 bg-amber/10 p-2 text-xs text-amber">{`Page in ${result.translation.language.name}, not machine-translated: its wording was not analysed. ${result.translation.detail}`}</p>
      )}

      {(c.iframes.length > 0 || c.downloads.length > 0) && (
        <div className="grid gap-4 md:grid-cols-2">
          {c.iframes.length > 0 && <Section title={`Frames (${c.iframes.length})`}><ul className="space-y-1">{c.iframes.map((f, i) => <li key={i} className="flex flex-wrap items-center gap-2">{f.hidden && <Badge tone="warn">hidden</Badge>}{f.src ? <Indicator value={f.src} max={70} /> : <span className="text-xs text-faint">no URL</span>}</li>)}</ul></Section>}
          {c.downloads.length > 0 && <Section title="Downloads triggered" note="Name, type and size only. Spectrix never fetches, opens or hashes the file."><ul className="space-y-1 text-xs">{c.downloads.map((d, i) => <li key={i} className="font-mono">{d.fileName ?? 'unnamed'} · {d.contentType ?? 'unknown type'}{d.bytes !== null ? ` · ${d.bytes} B` : ''} · {defang(d.host)}</li>)}</ul></Section>}
        </div>
      )}

      {c.truncated.length > 0 && <p role="status" className="rounded-lg border border-amber/40 bg-amber/10 p-2 text-xs text-amber">Capture truncated: {c.truncated.join('; ')}.</p>}
      {result.rawHtml !== null && (
        <details className="text-xs">
          <summary className="cursor-pointer text-amber">Raw HTML ({Math.round(result.rawHtml.length / 1024)} KB, hostile content shown as escaped text)</summary>
          <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-line bg-bg2 p-3 font-mono text-[11px] text-muted">{result.rawHtml}</pre>
        </details>
      )}
      <ProviderStrip providers={result.providers} />
    </div>
  );
}
