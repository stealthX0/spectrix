/**
 * QR-code decoding for quishing checks, in the browser only: images and PDF pages never leave the device.
 *
 * - zxing-wasm is the primary decoder (rotated, inverted and low-contrast codes, Micro QR, Aztec, Data Matrix); its WASM
 *   file is bundled with the app (no CDN), and it needs `'wasm-unsafe-eval'` in the CSP (public/_headers).
 * - jsQR (pure JavaScript) is the fallback when WebAssembly is blocked or fails to load.
 * - pdf.js renders the first pages of a PDF to a canvas so codes drawn in PDFs can be read; its worker is bundled too,
 *   and version 6 never evaluates code from the PDF.
 * Every library is lazy-loaded, so nothing is downloaded until there is an image or PDF to look at.
 *
 * Bounded: at most QR_LIMITS.images images and QR_LIMITS.pdfPages pages, images scaled down to QR_LIMITS.pixels, decoded
 * text capped. The decoded text is hostile: callers treat it as data and only follow it after shared/phishing/qr.ts has
 * validated it as an http(s) URL.
 */
import { isPdfBytes, type QrCode } from '../../shared/phishing/qr';

export const QR_LIMITS = { images: 12, pdfPages: 5, pdfs: 4, pixels: 4_000_000, text: 4096, perImage: 4, bytes: 15 * 1024 * 1024, imageMs: 15_000, pdfMs: 30_000 } as const;

/**
 * Rejects after `ms`. The phishing report waits for QR decoding before it investigates links, so a file that never
 * finishes decoding (a hostile PDF, a stuck WebAssembly load) must become an error line, not a report that never ends.
 */
export function withTimeout<T>(p: Promise<T>, ms: number, what: string): Promise<T> {
  let t: ReturnType<typeof setTimeout> | undefined;
  const limit = new Promise<never>((_, reject) => { t = setTimeout(() => reject(new Error(`${what} took longer than ${Math.round(ms / 1000)} s and was stopped`)), ms); });
  return Promise.race([p, limit]).finally(() => clearTimeout(t));
}

export interface QrDecoded { text: string; format: string }
/** Decodes one bitmap; the default tries zxing-wasm and falls back to jsQR. Injected in tests. */
export type QrDecoder = (img: ImageData) => Promise<QrDecoded[]>;
export interface QrScan { codes: QrCode[]; scanned: number; errors: string[]; engine: 'zxing' | 'jsqr' | null }

const IMAGE_EXT = /\.(png|jpe?g|gif|bmp|webp|avif)$/i;
/** Raster images createImageBitmap can open. SVG is left out: it is a document (scripts, links), not pixels. */
export const isQrImage = (f: { name: string; type: string }): boolean => (/^image\/(png|jpe?g|gif|bmp|webp|avif)$/i.test(f.type) || (!f.type && IMAGE_EXT.test(f.name)) || (f.type === 'application/octet-stream' && IMAGE_EXT.test(f.name)));
export const isQrPdf = (f: { name: string; type: string }): boolean => f.type === 'application/pdf' || /\.pdf$/i.test(f.name);

let engineUsed: QrScan['engine'] = null;

/**
 * The reader, configured once. zxing-wasm compares overrides shallowly, so passing a new locateFile function on every call
 * would re-instantiate (re-compile) the WebAssembly module for every image and PDF page.
 */
let reader: Promise<typeof import('zxing-wasm/reader')> | null = null;
function zxingReader(): Promise<typeof import('zxing-wasm/reader')> {
  reader ??= Promise.all([import('zxing-wasm/reader'), import('zxing-wasm/reader/zxing_reader.wasm?url')]).then(([mod, wasm]) => {
    // Serve the WASM from this app, never from the library's default CDN.
    mod.prepareZXingModule({ overrides: { locateFile: (path: string, prefix: string) => (path.endsWith('.wasm') ? wasm.default : prefix + path) } });
    return mod;
  }).catch((e: unknown) => { reader = null; throw e; });
  return reader;
}

async function zxing(img: ImageData): Promise<QrDecoded[]> {
  const { readBarcodes } = await zxingReader();
  const r = await readBarcodes(img, { formats: ['QRCode', 'MicroQRCode', 'Aztec', 'DataMatrix'], tryHarder: true, tryInvert: true, tryRotate: true, maxNumberOfSymbols: QR_LIMITS.perImage });
  engineUsed = 'zxing';
  return r.filter((x) => x.isValid && x.text).map((x) => ({ text: x.text.slice(0, QR_LIMITS.text), format: String(x.format) }));
}

async function jsqr(img: ImageData): Promise<QrDecoded[]> {
  const jsQR = (await import('jsqr')).default;
  const r = jsQR(img.data, img.width, img.height, { inversionAttempts: 'attemptBoth' });
  engineUsed = 'jsqr';
  return r?.data ? [{ text: r.data.slice(0, QR_LIMITS.text), format: 'QRCode' }] : [];
}

/** zxing-wasm first; jsQR when WebAssembly is blocked (CSP, old browser) or the module fails to load. */
export const defaultDecoder: QrDecoder = async (img) => {
  try { return await zxing(img); } catch { return jsqr(img); }
};

/** A bitmap of the image, scaled down to at most QR_LIMITS.pixels. Null when the browser cannot open it. */
export async function toImageData(blob: Blob): Promise<ImageData | null> {
  if (typeof createImageBitmap !== 'function' || typeof OffscreenCanvas !== 'function') throw new Error('This browser cannot decode images off-screen (createImageBitmap / OffscreenCanvas missing).');
  const bmp = await createImageBitmap(blob).catch(() => null);
  if (!bmp || !bmp.width || !bmp.height) return null;
  const scale = Math.min(1, Math.sqrt(QR_LIMITS.pixels / (bmp.width * bmp.height)));
  const c = new OffscreenCanvas(Math.max(1, Math.round(bmp.width * scale)), Math.max(1, Math.round(bmp.height * scale)));
  const g = c.getContext('2d');
  if (!g) return null;
  g.drawImage(bmp, 0, 0, c.width, c.height);
  bmp.close?.();
  return g.getImageData(0, 0, c.width, c.height);
}

/** Codes in up to QR_LIMITS.images images. A file that cannot be opened is an error line, never a silent miss. */
export async function qrFromImages(images: { name: string; blob: Blob }[], decode: QrDecoder = defaultDecoder, bitmap: (b: Blob) => Promise<ImageData | null> = toImageData, ms: number = QR_LIMITS.imageMs): Promise<QrScan> {
  const out: QrScan = { codes: [], scanned: 0, errors: [], engine: null };
  for (const img of images.slice(0, QR_LIMITS.images)) {
    if (img.blob.size > QR_LIMITS.bytes) { out.errors.push(`${img.name}: larger than ${QR_LIMITS.bytes / 1024 / 1024} MB, not scanned`); continue; }
    try {
      const found = await withTimeout((async () => {
        const d = await bitmap(img.blob);
        if (!d) return null;
        return decode(d);
      })(), ms, 'decoding');
      if (!found) { out.errors.push(`${img.name}: the image could not be opened`); continue; }
      out.scanned++;
      for (const x of found) out.codes.push({ text: x.text, source: img.name, format: x.format });
    } catch (e) {
      out.errors.push(`${img.name}: ${e instanceof Error ? e.message.slice(0, 160) : 'decoding failed'}`);
    }
  }
  if (images.length > QR_LIMITS.images) out.errors.push(`${images.length - QR_LIMITS.images} more image(s) not scanned (limit ${QR_LIMITS.images})`);
  out.engine = engineUsed;
  return out;
}

/** Codes drawn on the first QR_LIMITS.pdfPages pages of a PDF (pdf.js, scripting and eval off). */
export async function qrFromPdf(bytes: Uint8Array, name: string, decode: QrDecoder = defaultDecoder): Promise<QrScan> {
  const out: QrScan = { codes: [], scanned: 0, errors: [], engine: null };
  if (!isPdfBytes(bytes)) { out.errors.push(`${name}: not a PDF`); return out; }
  if (typeof OffscreenCanvas !== 'function') { out.errors.push(`${name}: this browser cannot render PDF pages off-screen`); return out; }
  const [pdfjs, worker] = await Promise.all([import('pdfjs-dist'), import('pdfjs-dist/build/pdf.worker.min.mjs?url')]);
  pdfjs.GlobalWorkerOptions.workerSrc = worker.default;
  // A copy: pdf.js transfers the buffer to its worker, and the caller still needs the bytes (hashing, content analysis).
  // pdf.js 6 has no eval path for PDF-supplied code (its isEvalSupported option was removed); XFA forms and font loading
  // stay off. The whole document is bounded by QR_LIMITS.pdfMs; on time-out the worker is destroyed.
  const task = pdfjs.getDocument({ data: bytes.slice(), enableXfa: false, disableFontFace: true, stopAtErrors: false });
  const deadline = Date.now() + QR_LIMITS.pdfMs;
  const left = () => Math.max(1, deadline - Date.now());
  let doc: Awaited<typeof task.promise>;
  try {
    doc = await withTimeout(task.promise, left(), `${name}: opening the PDF`);
  } catch (e) {
    await task.destroy().catch(() => undefined);
    throw e;
  }
  try {
    const pages = Math.min(doc.numPages, QR_LIMITS.pdfPages);
    for (let p = 1; p <= pages; p++) {
      try {
        if (Date.now() >= deadline) { out.errors.push(`${name}: stopped after ${QR_LIMITS.pdfMs / 1000} s, pages ${p} to ${pages} not scanned`); break; }
        const page = await withTimeout(doc.getPage(p), left(), `page ${p}`);
        const base = page.getViewport({ scale: 1 });
        const scale = Math.min(2, Math.sqrt(QR_LIMITS.pixels / Math.max(1, base.width * base.height)));
        const vp = page.getViewport({ scale });
        const c = new OffscreenCanvas(Math.max(1, Math.floor(vp.width)), Math.max(1, Math.floor(vp.height)));
        const g = c.getContext('2d');
        if (!g) throw new Error('no 2D canvas');
        const render = page.render({ canvas: c as unknown as HTMLCanvasElement, canvasContext: g as unknown as CanvasRenderingContext2D, viewport: vp });
        await withTimeout(render.promise, left(), `rendering page ${p}`).catch((e: unknown) => { render.cancel?.(); throw e; });
        out.scanned++;
        for (const x of await withTimeout(decode(g.getImageData(0, 0, c.width, c.height)), left(), `decoding page ${p}`)) out.codes.push({ text: x.text, source: name, page: p, format: x.format });
      } catch (e) {
        out.errors.push(`${name} page ${p}: ${e instanceof Error ? e.message.slice(0, 160) : 'render failed'}`);
      }
    }
    if (doc.numPages > QR_LIMITS.pdfPages) out.errors.push(`${name}: only the first ${QR_LIMITS.pdfPages} of ${doc.numPages} pages scanned`);
  } finally {
    await task.destroy().catch(() => undefined);
  }
  out.engine = engineUsed;
  return out;
}

/** Scans every image and PDF among `files`; other files are ignored. */
export async function qrFromFiles(files: File[], decode: QrDecoder = defaultDecoder): Promise<QrScan> {
  const images = files.filter(isQrImage).map((f) => ({ name: f.name || 'image', blob: f as Blob }));
  const pdfs = files.filter((f) => !isQrImage(f) && isQrPdf(f));
  const all: QrScan = images.length ? await qrFromImages(images, decode) : { codes: [], scanned: 0, errors: [], engine: null };
  if (pdfs.length > QR_LIMITS.pdfs) all.errors.push(`${pdfs.length - QR_LIMITS.pdfs} more PDF(s) not scanned (limit ${QR_LIMITS.pdfs})`);
  for (const f of pdfs.slice(0, QR_LIMITS.pdfs)) {
    if (f.size > QR_LIMITS.bytes) { all.errors.push(`${f.name}: larger than ${QR_LIMITS.bytes / 1024 / 1024} MB, not scanned`); continue; }
    try {
      const r = await qrFromPdf(new Uint8Array(await f.arrayBuffer()), f.name || 'document.pdf', decode);
      all.codes.push(...r.codes); all.scanned += r.scanned; all.errors.push(...r.errors); all.engine = r.engine ?? all.engine;
    } catch (e) {
      all.errors.push(`${f.name}: ${e instanceof Error ? e.message.slice(0, 160) : 'the PDF could not be opened'}`);
    }
  }
  return all;
}
