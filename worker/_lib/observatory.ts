/**
 * Mozilla HTTP Observatory (https://developer.mozilla.org/en-US/observatory): free, no API key.
 * Mozilla scans the host from its own network, so it sees the site as any visitor does, including a site served by
 * this very Worker, which cannot fetch its own zone from inside Cloudflare (it gets a Cloudflare error page instead).
 *
 * GET /api/v2/analyze returns the latest scan with its response headers and per-test results (the documented
 * POST /api/v2/scan returns only the grade and counts). A fresh scan runs at most once per host per minute;
 * within that window the cached scan is returned. A first scan of a host can take ~30 s.
 */
import { ApiError } from './errors';
import { getJson } from './providers';
import type { ObservatoryResult } from '../../shared/types';

export const OBSERVATORY_API = 'https://observatory-api.mdn.mozilla.net/api/v2/analyze';

interface RawTest { name?: string; title?: string; pass?: boolean | null; result?: string }
interface RawAnalyze {
  scan?: {
    error?: string | null;
    grade?: string | null;
    score?: number | null;
    status_code?: number | null;
    scanned_at?: string | null;
    tests_passed?: number | null;
    tests_quantity?: number | null;
    response_headers?: Record<string, unknown> | null;
  };
  tests?: Record<string, RawTest>;
}

export interface ObservatoryScan {
  result: ObservatoryResult;
  /** Response headers Mozilla saw on the final page; null when it returned none. */
  headers: Headers | null;
}

const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const str = (v: unknown): string | null => (typeof v === 'string' && v ? v : null);

/** Parses an analyze response. Throws when the scan itself failed, so `track()` records the step as failed. */
export function parseObservatory(host: string, raw: RawAnalyze): ObservatoryScan {
  const scan = raw?.scan;
  if (!scan || typeof scan !== 'object') throw new ApiError(502, 'UPSTREAM_ERROR', 'Mozilla Observatory returned no scan.');
  if (scan.error) throw new ApiError(502, 'UPSTREAM_ERROR', `Mozilla Observatory could not scan the host: ${String(scan.error).slice(0, 200)}`);

  let headers: Headers | null = null;
  if (scan.response_headers && typeof scan.response_headers === 'object') {
    headers = new Headers();
    for (const [k, v] of Object.entries(scan.response_headers)) {
      if (typeof v !== 'string') continue;
      try { headers.set(k, v); } catch { /* skip names/values the Headers class refuses */ }
    }
  }

  const failedTests = Object.entries(raw.tests ?? {})
    .filter(([, t]) => t && t.pass === false)
    .map(([key, t]) => ({ name: str(t.name) ?? key, title: str(t.title) ?? key, result: str(t.result) ?? 'failed' }));

  return {
    headers,
    result: {
      grade: str(scan.grade),
      score: num(scan.score),
      statusCode: num(scan.status_code),
      scannedAt: str(scan.scanned_at),
      detailsUrl: `https://developer.mozilla.org/en-US/observatory/analyze?host=${encodeURIComponent(host)}`,
      testsPassed: num(scan.tests_passed),
      testsQuantity: num(scan.tests_quantity),
      failedTests,
    },
  };
}

export async function observatoryScan(host: string, timeoutMs = 25_000): Promise<ObservatoryScan> {
  const raw = await getJson<RawAnalyze>(`${OBSERVATORY_API}?host=${encodeURIComponent(host)}`, {}, timeoutMs);
  return parseObservatory(host, raw);
}
