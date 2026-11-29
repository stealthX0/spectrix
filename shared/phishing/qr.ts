/**
 * Quishing: what the QR codes decoded from a message's images and PDFs mean (pure: no DOM, no network, no clock).
 *
 * The browser decodes the codes (src/lib/qr.ts); this module decides which decoded texts are links worth following,
 * turns them into link-stage entries (source 'qr') and findings, and reports the decoding as a visible check row.
 *
 * - Only text that parses as an http(s) URL is followed. Anything else (Wi-Fi settings, phone numbers, plain text) is
 *   shown, never followed or fetched.
 * - The decoded URL goes through the ordinary link pipeline (OpenPhish, the full URL lookup, the sandbox when the analyst
 *   ticked active scanning), so its reputation findings carry the points. The QR findings here describe the delivery
 *   trick; the one that names a malicious lookup result scores nothing itself, so nothing counts twice.
 */
import { parseTargetUrl } from '../url';
import { check, makeFinding } from './findings';
import type { CheckResult, Finding } from './types';

export interface QrCode {
  /** Decoded text (hostile, capped by the decoder). */
  text: string;
  /** File name of the image or PDF it came from. */
  source: string;
  /** PDF page number, 1-based. */
  page?: number;
  format?: string;
}

export interface QrStageState {
  status: 'complete' | 'failed' | 'skipped' | 'not_applicable';
  codes: QrCode[];
  /** Images and PDF pages actually decoded. */
  scanned: number;
  errors: string[];
}

export const MAX_QR_LINKS = 20;
const SRC = 'qr-decoder';

/** True when the bytes start with "%PDF-" (within the first 1 KB, as readers allow). */
export function isPdfBytes(bytes: Uint8Array): boolean {
  const head = new TextDecoder('latin1').decode(bytes.subarray(0, 1024));
  return head.includes('%PDF-');
}

const where = (c: QrCode): string => `${c.source}${c.page ? `, page ${c.page}` : ''}`;
const clip = (s: string, n: number): string => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

/** The http(s) URL a decoded text stands for, or null. Bare "www." hosts count; "example.com" alone does not. */
export function qrUrlOf(text: string): string | null {
  const t = String(text ?? '').trim().slice(0, 2048);
  if (!/^(?:h(?:tt|xx)ps?:\/\/|www\.)/i.test(t) || /\s/.test(t)) return null;
  const p = parseTargetUrl(t);
  return p.ok ? p.value.lookupUrl : null;
}

/** One link-stage entry per distinct decoded URL, best first (the order the codes were found). */
export function qrLinks(codes: QrCode[]): { url: string; source: string }[] {
  const out = new Map<string, string>();
  for (const c of codes) {
    const u = qrUrlOf(c.text);
    if (u && !out.has(u)) out.set(u, where(c));
    if (out.size >= MAX_QR_LINKS) break;
  }
  return [...out].map(([url, source]) => ({ url, source }));
}

export interface QrFindingContext {
  /** The message tells the reader to scan a code (content_qr_lure). */
  lureWording: boolean;
  /** Full-lookup verdicts of the link stage, by URL. */
  verdicts?: Record<string, string | undefined>;
}

export function qrFindings(codes: QrCode[], ctx: QrFindingContext): Finding[] {
  const out: Finding[] = [];
  const links = qrLinks(codes);
  for (const l of links) {
    out.push(makeFinding({
      id: 'qr_decoded_url', dimension: 'url', severity: 'info', reliability: 'high', exactness: 'exact', trust: 'derived', source: SRC,
      title: `QR code in ${l.source} leads to ${safeHost(l.url)}`,
      detail: 'The code was decoded on this device and its link was checked like the other links in the message. Link scanners and Safe Links do not see URLs that live in pixels, so a QR code is a common way to slip a phishing link past them and onto a phone.',
      evidence: [clip(l.url, 200)], indicator: { type: 'url', value: l.url },
    }));
    const v = ctx.verdicts?.[l.url];
    if (v === 'malicious' || v === 'suspicious') {
      out.push(makeFinding({
        id: 'qr_url_malicious', dimension: 'url', severity: v === 'malicious' ? 'high' : 'medium', reliability: 'high', exactness: 'exact', trust: 'derived', source: SRC,
        title: `The QR code in ${l.source} leads to a ${v} link`,
        detail: `The URL hidden in the QR code was looked up and judged ${v}; see the link's own findings for who said so. A phone that scans it bypasses the mail gateway and the desktop's protections.`,
        evidence: [clip(l.url, 200)], indicator: { type: 'url', value: l.url },
      }));
    }
  }
  if (links.length && ctx.lureWording) {
    out.push(makeFinding({
      id: 'qr_with_lure', dimension: 'content', severity: 'medium', reliability: 'medium', exactness: 'related', trust: 'derived', source: SRC,
      title: 'The message tells you to scan a QR code, and the code carries a link',
      detail: 'Quishing pairs "scan this code to keep your account / sign your document" wording with a QR code, so the victim opens the link on a phone outside the company’s protections. Genuine services rarely ask for a sign-in this way.',
      evidence: links.slice(0, 3).map((l) => `${l.source}: ${clip(l.url, 160)}`),
    }));
  }
  const texts = codes.filter((c) => !qrUrlOf(c.text)).slice(0, 5);
  for (const c of texts) {
    out.push(makeFinding({
      id: 'qr_decoded_text', dimension: 'content', severity: 'info', reliability: 'high', exactness: 'exact', trust: 'derived', source: SRC,
      title: `QR code in ${where(c)} holds text, not a web link`,
      detail: 'Shown for review only; it is never followed. Codes can also carry phone numbers, Wi-Fi settings or payment details.',
      evidence: [clip(c.text.replace(/[\u0000-\u001f\u007f]/g, ' '), 200)],
    }));
  }
  return out;
}

/** The decoding as one visible check row: what was scanned, what was found, and every file that could not be read. */
export function qrCheck(s: QrStageState): CheckResult {
  const links = qrLinks(s.codes).length;
  const detail = [s.errors.length ? `Not scanned: ${s.errors.slice(0, 4).join('; ')}${s.errors.length > 4 ? ` (+${s.errors.length - 4} more)` : ''}` : '', 'Decoded on this device; the images never leave it.'].filter(Boolean).join(' ');
  if (s.status === 'not_applicable') return check('urls.qr', 'urls', 'QR codes in images and PDFs', 'not_applicable', null, 'No image or PDF to scan.');
  if (s.status === 'skipped') return check('urls.qr', 'urls', 'QR codes in images and PDFs', 'skipped', null, s.errors[0] ?? 'QR decoding did not run.');
  if (s.status === 'failed' || (!s.scanned && s.errors.length)) return check('urls.qr', 'urls', 'QR codes in images and PDFs', 'failed', null, detail);
  const result = s.codes.length ? `${s.codes.length} code${s.codes.length === 1 ? '' : 's'}, ${links} link${links === 1 ? '' : 's'}` : 'no QR code found';
  return check('urls.qr', 'urls', 'QR codes in images and PDFs', 'complete', result, `${s.scanned} image${s.scanned === 1 ? '' : 's'} or page${s.scanned === 1 ? '' : 's'} scanned. ${detail}`);
}

const safeHost = (u: string): string => { try { return new URL(u).hostname; } catch { return u; } };
