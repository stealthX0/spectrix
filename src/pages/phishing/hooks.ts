import { useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../../lib/api';
import { planSenderChecks, type SenderCheckRequest, type SenderCheckResponse } from '../../../shared/phishing/sender';
import { assembleUrlStage, type RankedLink, type UrlStageResult } from '../../../shared/phishing/urlTriage';
import { pickRenderTargets } from '../../../shared/phishing/renderedPage';
import type { ParseStageResult } from '../../../shared/phishing/parse';
import type { PhishingInput } from '../../../shared/phishing/types';

/** Links that get a full lookup per analysis (the server's hard cap is also 4: VirusTotal's free tier allows about 4 requests a minute). The sender domain, when present, is always the first of them. */
export const MAX_FULL_LOOKUPS = 4;

export type Slot = { req: SenderCheckRequest; state: 'running' | 'done'; res?: SenderCheckResponse; error?: string };

/**
 * Runs the sender / infrastructure lookups one request at a time (3 in parallel), so each call has its own upstream budget.
 * Aborted when the result goes away. Also records when the last lookup returned.
 */
export function useSenderStage(parse: ParseStageResult) {
  const plan = useMemo(() => planSenderChecks(parse), [parse]);
  const [slots, setSlots] = useState<Slot[]>([]);
  const [finishedAt, setFinishedAt] = useState<number | null>(null);
  useEffect(() => {
    const ac = new AbortController();
    setSlots(plan.requests.map((req) => ({ req, state: 'running' as const })));
    setFinishedAt(null);
    let next = 0;
    // Address checks (IPQS, which can fall back to UserCheck) go one at a time: UserCheck plans have a request-rate limit,
    // and a check that is rate limited is retried once.
    let ucTail: Promise<unknown> = Promise.resolve();
    const send = (req: SenderCheckRequest) => api<SenderCheckResponse>('/api/phishing/sender', { method: 'POST', body: req, signal: ac.signal });
    const sendUserCheck = async (req: SenderCheckRequest) => {
      const first = await send(req);
      const c = first.data.checks[0];
      if (c?.status === 'failed' && /rate limit/i.test(c.detail ?? '') && !ac.signal.aborted) {
        await new Promise((res) => setTimeout(res, 1500));
        return send(req);
      }
      return first;
    };
    const dispatch = (req: SenderCheckRequest) => {
      if (req.check !== 'usercheck' && req.check !== 'ipqs') return send(req);
      const p = ucTail.then(() => sendUserCheck(req));
      ucTail = p.catch(() => undefined);
      return p;
    };
    const worker = async () => {
      while (next < plan.requests.length && !ac.signal.aborted) {
        const i = next++;
        const req = plan.requests[i];
        let patch: Partial<Slot>;
        try {
          const { data } = await dispatch(req);
          patch = { state: 'done', res: data };
        } catch (e) {
          if (ac.signal.aborted) return;
          patch = { state: 'done', error: e instanceof Error ? e.message : 'The lookup failed.' };
        }
        setSlots((cur) => cur.map((s, j) => (j === i ? { ...s, ...patch } : s)));
      }
    };
    void Promise.all([worker(), worker(), worker()]).then(() => { if (!ac.signal.aborted && plan.requests.length > 0) setFinishedAt(Date.now()); });
    return () => ac.abort();
  }, [plan]);
  const findings = useMemo(() => slots.flatMap((s) => s.res?.findings ?? []), [slots]);
  const results = useMemo(() => slots.flatMap((s) => (s.res ? [s.res] : [])), [slots]);
  const running = slots.filter((s) => s.state === 'running').length;
  /** True once every planned lookup has returned (or errored), or when there was nothing to look up. */
  const settled = plan.requests.length === 0 || finishedAt !== null;
  return { plan, slots, findings, results, running, finishedAt, settled };
}
export type SenderStage = ReturnType<typeof useSenderStage>;

/** Folds a later batch into what is already known, then rebuilds findings and check rows from the merged state. */
export function mergeStage(prev: UrlStageResult | null, next: UrlStageResult): UrlStageResult {
  const lookups = { ...(prev?.lookups ?? {}), ...next.lookups };
  const lookupData = { ...(prev?.lookupData ?? {}), ...(next.lookupData ?? {}) };
  const lookupErrors = Object.fromEntries(Object.entries({ ...(prev?.lookupErrors ?? {}), ...next.lookupErrors }).filter(([u]) => !lookups[u]));
  const ranked: RankedLink[] = next.ranked.map((l) => ({ ...l, tier: lookups[l.url] || lookupErrors[l.url] ? 'deep' : l.tier }));
  // maxDeep only tells buildUrlChecks that full lookups were requested (any value above 0); it is not a cap here.
  return assembleUrlStage({ ...next, ranked, lookups, lookupData, lookupErrors, deepChecked: [...new Set([...(prev?.deepChecked ?? []), ...next.deepChecked])], maxDeep: 1 });
}

/** True for a request that was cancelled on purpose (a newer run, or the result went away), which is never an error. */
export const isAbort = (e: unknown, signal: AbortSignal): boolean => signal.aborted || (e instanceof Error && e.name === 'AbortError');

/**
 * One link-stage request on the controller of the run that made it (26 Nov review, F-16). Checking that run's own signal,
 * not whichever controller is current, keeps a cancelled request (React StrictMode's mount → cleanup → mount, or a re-run)
 * from leaving a stale error behind after the newer run succeeds.
 */
export async function callUrlStage(send: (signal: AbortSignal) => Promise<UrlStageResult>, signal: AbortSignal, on: { data: (d: UrlStageResult) => void; error: (message: string) => void }): Promise<UrlStageResult | null> {
  try {
    const data = await send(signal);
    if (signal.aborted) return null;
    on.data(data);
    return data;
  } catch (e) {
    if (!isAbort(e, signal)) on.error(e instanceof Error ? e.message : 'The link investigation failed.');
    return null;
  }
}

/** Links found inside attachments by the content analysis, added to the link stage once that analysis has finished. */
export interface AttachmentLinks {
  /** Attachment URLs, best first. */
  urls: string[];
  /** False while the attachments are still being read: the link investigation waits for their URLs. */
  ready: boolean;
  /** URLs whose original link carried an e-mail address in its `#fragment` (dropped from the URL itself). */
  fragmentEmail?: ReadonlySet<string>;
}
/** Attachment URLs sent with the message's own links (the request takes at most 200 links in all). */
export const MAX_ATTACHMENT_LINKS = 20;
const NO_ATTACHMENT_LINKS: AttachmentLinks = { urls: [], ready: true };

/**
 * The order of the full lookups after the first request: the top attachment URL, the sender domain and the top body link
 * first (they are also the pages rendered by Browserless, see shared/phishing/renderedPage.ts), then the other candidates
 * by rank. Only links not looked up yet are returned.
 */
export function lookupOrder(st: UrlStageResult, attachmentTop: string | null): string[] {
  const priority = pickRenderTargets(st.ranked, attachmentTop).map((t) => t.url);
  const open = (u: string) => !st.lookups[u] && !st.lookupErrors[u];
  return [...new Set([...priority, ...st.deepCandidates])].filter(open);
}

export interface LinkStage {
  stage: UrlStageResult | null;
  busy: boolean;
  error: string | null;
  /** Triage + feed check + full lookups on the top MAX_FULL_LOOKUPS links, one request each. */
  run: () => Promise<void>;
  /** Candidates that have not had a full lookup yet. */
  remaining: string[];
  /** When the last investigation request returned (epoch ms). */
  investigatedAt: number | null;
  /** True once the automatic investigation after parsing has finished (succeeded or failed), or when there are no links. */
  settled: boolean;
  /** True when the analyst ticked "Visit the links": only then are the links themselves requested. */
  active: boolean;
  /** The top-ranked URL found inside the attachments, when any (it is looked up and its page rendered). */
  attachmentTop?: string | null;
}

/**
 * The link investigation. It runs once automatically after parsing (the sender domain first, then the next-ranked links, up to MAX_FULL_LOOKUPS, one full lookup per request), and the analyst can
 * re-run it or deep-check further links afterwards. One full lookup per request.
 * `visitLinks` is the analyst's opt-in for this investigation: only then do the full lookups request the links themselves
 * (redirect trace). Otherwise every lookup, including re-runs, is passive.
 */
export function useLinkStage(r: ParseStageResult, input: PhishingInput, visitLinks = false, fromAttachments: AttachmentLinks = NO_ATTACHMENT_LINKS, fromQr: AttachmentLinks = NO_ATTACHMENT_LINKS): LinkStage {
  const [stage, setStage] = useState<UrlStageResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [investigatedAt, setInvestigatedAt] = useState<number | null>(null);
  const attachmentUrls = useMemo(() => fromAttachments.urls.slice(0, MAX_ATTACHMENT_LINKS), [fromAttachments.urls]);
  const qrUrls = useMemo(() => fromQr.urls.slice(0, MAX_ATTACHMENT_LINKS), [fromQr.urls]);
  const attachmentTop = attachmentUrls[0] ?? null;
  const hasLinks = r.links.length > 0 || attachmentUrls.length > 0 || qrUrls.length > 0;
  const inputsReady = fromAttachments.ready && fromQr.ready;
  const [settled, setSettled] = useState(r.links.length === 0 && inputsReady && attachmentUrls.length === 0 && qrUrls.length === 0);
  const abort = useRef<AbortController | null>(null);
  useEffect(() => () => abort.current?.abort(), []);

  const payload = (deep?: string[]) => ({
    links: [
      // QR links go first so the 200-link cap never drops them: a link hidden in a code is one the reader is told to open.
      ...qrUrls.map((url) => ({ url, text: null, sources: ['qr' as const], count: 1, wrapped: false, fragmentEmail: !!fromQr.fragmentEmail?.has(url) })),
      ...r.links.map((l) => ({ url: l.normalized, text: l.text, sources: l.sources, count: l.count, wrapped: !!l.wrapper, fragmentEmail: !!l.fragmentEmail })),
      ...attachmentUrls.map((url) => ({ url, text: null, sources: ['attachment' as const], count: 1, wrapped: false })),
    ].slice(0, 200),
    context: {
      senderDomains: r.indicators.domains.filter((d) => d.roles.some((x) => ['from', 'return_path', 'dkim', 'sender_header'].includes(x))).map((d) => d.domain),
      claimedDomains: input.sender?.domain ? [input.sender.domain] : [],
      displayName: input.sender?.displayName || r.forensics?.addresses.from[0]?.display || undefined,
      subject: r.content.subject ?? input.subject,
      text: r.content.text.slice(0, 20_000),
    },
    // One full lookup per request: each lookup fans out into many outbound calls, and every request is its own Worker invocation with its own allowance.
    ...(deep ? { deep, maxDeep: deep.length } : { maxDeep: 1 }),
    active: visitLinks,
  });

  const call = (signal: AbortSignal, deep?: string[]): Promise<UrlStageResult | null> => callUrlStage(
    async (sig) => (await api<UrlStageResult>('/api/phishing/urls', { method: 'POST', body: payload(deep), signal: sig })).data,
    signal,
    { data: (data) => { setStage((p) => mergeStage(p, data)); setInvestigatedAt(Date.now()); }, error: setError },
  );
  const pending = (st: UrlStageResult | null) => (st ? st.deepCandidates.filter((u) => !st.lookups[u] && !st.lookupErrors[u]) : []);

  const run = async () => {
    abort.current?.abort();
    const ac = new AbortController();
    abort.current = ac;
    setBusy(true); setError(null);
    // Triage + feed check + the top link, then the top attachment link, the sender domain and the top body link (the pages
    // that are also rendered), then the next-ranked links, one request each, up to MAX_FULL_LOOKUPS in all.
    const first = await call(ac.signal);
    let acc = first;
    for (let n = 1; acc && n < MAX_FULL_LOOKUPS; n++) {
      const next = lookupOrder(acc, attachmentTop)[0];
      if (!next) break;
      const d = await call(ac.signal, [next]);
      if (!d) break;
      acc = mergeStage(acc, d);
    }
    if (ac.signal.aborted) return; // superseded by a newer run (or the report went away): that run settles it
    setBusy(false);
    setSettled(true);
  };

  // Always investigate once after parsing, once the attachments' URLs are known; the report waits for this to settle.
  useEffect(() => {
    if (!inputsReady) return;
    if (hasLinks) void run(); else setSettled(true);
  }, [inputsReady]); // eslint-disable-line react-hooks/exhaustive-deps

  return { stage, busy, error, run, remaining: pending(stage), investigatedAt, settled, active: visitLinks, attachmentTop };
}
