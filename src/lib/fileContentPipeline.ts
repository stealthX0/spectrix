/**
 * Enrichment of a content-analysed file: the extracted URLs go through the existing URL lookup, the highest-ranked few
 * through the existing rendered-page capture, and hashes of embedded files through the existing hash lookup.
 *
 * Quota protection (nothing here adds a limiter; it paces itself under the Worker's):
 *  - ranked first, capped: LOOKUP_TOP lookups, CAPTURE_TOP captures, HASH_TOP hash lookups; the rest wait for a button;
 *  - lanes: 2 lookups, 1 capture and 1 hash at a time, all drawing on one rolling cost window kept under the per-client
 *    request limit (costs mirror worker/_lib/ratelimit.ts costFor; a test pins them);
 *  - a 429 pauses every lane for Retry-After (capped) and retries once; a second 429 stops the automatic work with the
 *    reason shown on each remaining item;
 *  - a capture that comes back skipped or busy (per-client allowance, unit budget, Browserless) stops further automatic
 *    captures, with the reason on each URL;
 *  - the URL is never requested from here or from the Worker's lookup (passive lookups only);
 *  - everything is aborted when a new file loads or the page is left, and a late result is dropped by session token.
 * Pure of React and the DOM: dependencies are injected so it is unit-tested with a fake clock.
 */
import type { FileReputation, UrlLookup } from '../../shared/types';
import type { SandboxCaptureResult } from '../../shared/pageCapture';
import type { HashRow, Step, UrlRow } from '../../shared/fileContent/enrich';
import type { ContentReport, EmbeddedFile } from '../../shared/fileContent/types';
import { captureBlocked, requestFailure } from '../components/sandbox/captureTrigger';

export const PIPELINE = {
  lookupTop: 10,
  captureTop: 3,
  hashTop: 6,
  lookupConcurrency: 2,
  captureConcurrency: 1,
  hashConcurrency: 1,
  /** Cost units per rolling minute this pipeline may spend (the Worker allows 60 per client per minute for everything). */
  costPerMinute: 36,
  windowMs: 60_000,
  /** Longest pause honoured for a 429's Retry-After. */
  maxPauseMs: 90_000,
} as const;

/** Mirrors costFor() in worker/_lib/ratelimit.ts for the three endpoints used here. */
export const COST = { lookup: 3, capture: 5, hash: 3 } as const;

export interface PipelineDeps {
  lookup(url: string, signal: AbortSignal): Promise<UrlLookup>;
  capture(url: string, signal: AbortSignal): Promise<SandboxCaptureResult>;
  hash(sha256: string, signal: AbortSignal): Promise<FileReputation>;
  now(): number;
  sleep(ms: number, signal: AbortSignal): Promise<void>;
}

export interface PipelineState {
  session: number;
  urls: UrlRow[];
  hashes: HashRow[];
  /** Set while every lane waits out a rate-limit pause. */
  pausedFor: string | null;
  /** Set when automatic work stopped early, with the reason. */
  stopped: string | null;
  /** True while automatic work is queued or running. */
  busy: boolean;
}

const WEIGHT: Record<string, number> = { executable: 6, 'macro document': 5, script: 4, shortcut: 4, 'disk image': 3, archive: 2 };

/** Rolling-window cost pacer. */
export function createPacer(o: { budget: number; windowMs: number; now: () => number; sleep: (ms: number, s: AbortSignal) => Promise<void> }) {
  const log: { t: number; cost: number }[] = [];
  let pausedUntil = 0;
  return {
    async acquire(cost: number, signal: AbortSignal): Promise<void> {
      for (;;) {
        if (signal.aborted) throw new DOMException('Aborted', 'AbortError');
        const now = o.now();
        if (now < pausedUntil) { await o.sleep(pausedUntil - now, signal); continue; }
        while (log.length && log[0].t <= now - o.windowMs) log.shift();
        const used = log.reduce((n, e) => n + e.cost, 0);
        if (used + cost <= o.budget || log.length === 0) { log.push({ t: now, cost }); return; }
        await o.sleep(Math.max(50, log[0].t + o.windowMs - now), signal);
      }
    },
    pause(ms: number) { pausedUntil = Math.max(pausedUntil, o.now() + ms); },
    pausedUntil: () => pausedUntil,
  };
}

const status429 = (e: unknown): { retryAfter: number | null } | null => {
  const err = e as { status?: unknown; retryAfter?: unknown } | null;
  return err && err.status === 429 ? { retryAfter: typeof err.retryAfter === 'number' ? err.retryAfter : null } : null;
};
const isAbort = (e: unknown) => e instanceof DOMException && e.name === 'AbortError';

const idle = <T,>(): Step<T> => ({ status: 'idle' });

export function emptyState(session = 0): PipelineState {
  return { session, urls: [], hashes: [], pausedFor: null, stopped: null, busy: false };
}

export function rankEmbedded(files: EmbeddedFile[]): EmbeddedFile[] {
  const seen = new Set<string>();
  const w = (f: EmbeddedFile) => Math.max(0, ...Object.entries(WEIGHT).filter(([k]) => f.why.startsWith(k)).map(([, v]) => v));
  return [...files].sort((a, b) => w(b) - w(a)).filter((f) => (seen.has(f.sha256) ? false : (seen.add(f.sha256), true)));
}

export function createPipeline(deps: PipelineDeps, onChange: (s: PipelineState) => void) {
  let session = 0;
  let ctrl = new AbortController();
  let state = emptyState();
  let pacer = createPacer({ budget: PIPELINE.costPerMinute, windowMs: PIPELINE.windowMs, now: deps.now, sleep: deps.sleep });
  let stopAuto: string | null = null;
  let stopCapture: string | null = null;
  let pending = 0;

  const emit = () => onChange(state);
  const patchUrl = (url: string, mine: number, f: (r: UrlRow) => UrlRow) => {
    if (mine !== session) return;
    state = { ...state, urls: state.urls.map((r) => (r.record.url === url ? f(r) : r)) };
    emit();
  };
  const patchHash = (sha: string, mine: number, f: (r: HashRow) => HashRow) => {
    if (mine !== session) return;
    state = { ...state, hashes: state.hashes.map((r) => (r.file.sha256 === sha ? f(r) : r)) };
    emit();
  };
  const setMeta = (mine: number, meta: Partial<Pick<PipelineState, 'pausedFor' | 'stopped' | 'busy'>>) => { if (mine === session) { state = { ...state, ...meta }; emit(); } };
  const finishIfIdle = (mine: number) => { if (mine === session && pending === 0 && state.busy) setMeta(mine, { busy: false, pausedFor: null }); };

  /** One paced request; a first 429 pauses all lanes and retries, a second one is thrown to the caller. */
  async function paced<T>(mine: number, cost: number, fn: (s: AbortSignal) => Promise<T>): Promise<T> {
    const signal = ctrl.signal;
    for (let attempt = 0; ; attempt++) {
      await pacer.acquire(cost, signal);
      if (mine !== session) throw new DOMException('Aborted', 'AbortError');
      try { return await fn(signal); }
      catch (e) {
        const rl = status429(e);
        if (!rl || attempt > 0) throw e;
        const wait = Math.min((rl.retryAfter ?? 30) * 1000, PIPELINE.maxPauseMs);
        pacer.pause(wait);
        setMeta(mine, { pausedFor: `Spectrix's request limit was reached; waiting ${Math.ceil(wait / 1000)} s before retrying.` });
        await deps.sleep(wait, signal);
        setMeta(mine, { pausedFor: null });
      }
    }
  }

  const rateStop = (mine: number) => {
    stopAuto = "Spectrix's request limit was reached again, so automatic lookups stopped. Use the buttons to retry later.";
    setMeta(mine, { stopped: stopAuto });
  };

  async function doLookup(url: string, mine: number, auto: boolean): Promise<UrlLookup | null> {
    if (auto && stopAuto) { patchUrl(url, mine, (r) => ({ ...r, lookup: { status: 'skipped', reason: stopAuto! } })); return null; }
    patchUrl(url, mine, (r) => ({ ...r, lookup: { status: 'running' } }));
    try {
      const l = await paced(mine, COST.lookup, (s) => deps.lookup(url, s));
      patchUrl(url, mine, (r) => ({ ...r, lookup: { status: 'done', result: l } }));
      return l;
    } catch (e) {
      if (isAbort(e) || mine !== session) return null;
      const f = requestFailure(e);
      if (status429(e) && auto) rateStop(mine);
      patchUrl(url, mine, (r) => ({ ...r, lookup: { status: f.status, reason: f.reason } }));
      return null;
    }
  }

  async function doCapture(url: string, mine: number, auto: boolean, lookup: UrlLookup | null): Promise<void> {
    if (auto && (stopAuto || stopCapture)) { patchUrl(url, mine, (r) => ({ ...r, capture: { status: 'skipped', reason: `Not attempted: ${stopCapture ?? stopAuto}` } })); return; }
    const blocked = lookup ? captureBlocked(lookup) : null;
    if (blocked) { patchUrl(url, mine, (r) => ({ ...r, capture: { status: 'skipped', reason: `Not captured: ${blocked}` } })); return; }
    patchUrl(url, mine, (r) => ({ ...r, capture: { status: 'running' } }));
    try {
      const res = await paced(mine, COST.capture, (s) => deps.capture(url, s));
      if (mine !== session) return;
      // skipped / busy mean the allowance, a budget or the browser service said no: stop spending automatic captures
      if (auto && (res.status === 'skipped' || res.status === 'busy')) stopCapture = res.reason ?? 'the capture service declined';
      patchUrl(url, mine, (r) => ({ ...r, capture: { status: 'done', result: res } }));
    } catch (e) {
      if (isAbort(e) || mine !== session) return;
      const f = requestFailure(e);
      if (status429(e) && auto) rateStop(mine);
      if (auto && f.status === 'skipped') stopCapture = f.reason;
      patchUrl(url, mine, (r) => ({ ...r, capture: { status: f.status, reason: f.reason } }));
    }
  }

  async function doHash(sha: string, mine: number, auto: boolean): Promise<void> {
    if (auto && stopAuto) { patchHash(sha, mine, (r) => ({ ...r, lookup: { status: 'skipped', reason: stopAuto! } })); return; }
    patchHash(sha, mine, (r) => ({ ...r, lookup: { status: 'running' } }));
    try {
      const rep = await paced(mine, COST.hash, (s) => deps.hash(sha, s));
      patchHash(sha, mine, (r) => ({ ...r, lookup: { status: 'done', result: rep } }));
    } catch (e) {
      if (isAbort(e) || mine !== session) return;
      const f = requestFailure(e);
      if (status429(e) && auto) rateStop(mine);
      patchHash(sha, mine, (r) => ({ ...r, lookup: { status: f.status, reason: f.reason } }));
    }
  }

  /** Runs `items` through `fn` with at most `n` in flight. */
  async function pool<T>(items: T[], n: number, fn: (t: T) => Promise<void>): Promise<void> {
    const q = [...items];
    await Promise.all(Array.from({ length: Math.min(n, q.length) }, async () => { for (let t = q.shift(); t !== undefined; t = q.shift()) await fn(t); }));
  }

  return {
    getState: () => state,
    /** Begins enrichment for a new report; anything still running for the previous file is aborted and its results dropped. */
    start(report: ContentReport): void {
      ctrl.abort();
      session++;
      ctrl = new AbortController();
      pacer = createPacer({ budget: PIPELINE.costPerMinute, windowMs: PIPELINE.windowMs, now: deps.now, sleep: deps.sleep });
      stopAuto = null; stopCapture = null; pending = 0;
      const mine = session;
      const ranked = rankEmbedded(report.embedded);
      const lookupSet = new Set(report.urls.slice(0, PIPELINE.lookupTop).map((u) => u.url));
      const captureSet = new Set(report.urls.slice(0, PIPELINE.captureTop).map((u) => u.url));
      const hashSet = new Set(ranked.slice(0, PIPELINE.hashTop).map((f) => f.sha256));
      state = {
        session: mine,
        urls: report.urls.map((record) => ({ record, lookup: lookupSet.has(record.url) ? ({ status: 'queued' } as Step<UrlLookup>) : idle<UrlLookup>(), capture: captureSet.has(record.url) ? ({ status: 'queued' } as Step<SandboxCaptureResult>) : idle<SandboxCaptureResult>() })),
        hashes: ranked.map((file) => ({ file, lookup: hashSet.has(file.sha256) ? ({ status: 'queued' } as Step<FileReputation>) : idle<FileReputation>() })),
        pausedFor: null, stopped: null, busy: lookupSet.size + hashSet.size > 0,
      };
      emit();
      if (!state.busy) return;
      pending = 3;
      const done = () => { pending--; finishIfIdle(mine); };
      const captures: { url: string; lookup: UrlLookup | null }[] = [];
      let lookupsDone = false;
      let captureWake: (() => void) | null = null;

      const lookups = pool([...lookupSet], PIPELINE.lookupConcurrency, async (url) => {
        const l = await doLookup(url, mine, true);
        if (mine !== session) return;
        if (captureSet.has(url)) {
          if (l) { captures.push({ url, lookup: l }); captureWake?.(); }
          else patchUrl(url, mine, (r) => (r.capture.status === 'queued' ? { ...r, capture: { status: 'skipped', reason: 'Not attempted: the lookup did not finish, and the page is only captured after a lookup.' } } : r));
        }
      }).finally(() => { lookupsDone = true; captureWake?.(); done(); });

      const captureLane = (async () => {
        while (mine === session) {
          const next = captures.shift();
          if (next) { await doCapture(next.url, mine, true, next.lookup); continue; }
          if (lookupsDone) break;
          await new Promise<void>((res) => { captureWake = res; });
        }
      })().finally(done);

      const hashes = pool([...hashSet], PIPELINE.hashConcurrency, (sha) => doHash(sha, mine, true)).finally(done);
      void Promise.allSettled([lookups, captureLane, hashes]);
    },
    /** The "Look up" button: one URL, paced, outside the automatic caps. */
    async lookupUrl(url: string): Promise<void> { const mine = session; await doLookup(url, mine, false); },
    /** The "Capture" button. Runs the lookup first when there is none (the capture needs its scope check). */
    async captureUrl(url: string): Promise<void> {
      const mine = session;
      const row = state.urls.find((r) => r.record.url === url);
      if (!row) return;
      let l = row.lookup.status === 'done' ? row.lookup.result : null;
      if (!l) l = await doLookup(url, mine, false);
      if (mine !== session) return;
      await doCapture(url, mine, false, l);
    },
    async lookupHash(sha256: string): Promise<void> { const mine = session; await doHash(sha256, mine, false); },
    /** New file or leaving the page: abort everything, drop every pending result. */
    abort(): void { ctrl.abort(); session++; ctrl = new AbortController(); stopAuto = null; stopCapture = null; pending = 0; state = emptyState(session); emit(); },
  };
}
