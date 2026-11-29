/**
 * W4 browser smoke test: QR decoding in a real Chromium, through the app's own modules, under the production CSP.
 *
 *   npm run test:qr-browser        (needs Playwright's Chromium; starts and stops a Vite dev server itself)
 *
 * Builds, locally and offline:
 *   - three QR codes (zxing-wasm writer),
 *   - a two-page PDF printed by Chromium with a vector QR code on page 2 only,
 *   - an .eml with an inline cid: picture (QR), a PNG attachment (QR) and the PDF attachment,
 * then, in the page, parses the .eml with src/lib/emailFile.ts (parseEmailFile) and decodes with src/lib/qr.ts
 * (qrFromFiles). Passes when all three links come back, the PDF one from page 2, decoded by zxing (WebAssembly) and not
 * the jsQR fallback, with the Content-Security-Policy of public/_headers applied to the page.
 *
 * Not part of `npm test` (it needs a browser and a dev server). Nothing is fetched from the internet.
 */
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { prepareZXingModule, writeBarcode } from 'zxing-wasm/writer';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright') as typeof import('playwright');

const PORT = 5199;
const ORIGIN = `http://127.0.0.1:${PORT}`;
const LINKS = { inline: 'https://inline-cid.qr-test.example/a', png: 'https://png-attachment.qr-test.example/b', pdf: 'https://pdf-page-two.qr-test.example/c' };

/** The Content-Security-Policy line of public/_headers, as production serves it. */
function productionCsp(): string {
  const line = readFileSync(new URL('../public/_headers', import.meta.url), 'utf8').split('\n').find((l) => l.trim().startsWith('Content-Security-Policy:'));
  if (!line) throw new Error('No Content-Security-Policy in public/_headers');
  // upgrade-insecure-requests would push the plain-http dev server's requests to https: drop it for the local test only.
  return line.trim().replace(/^Content-Security-Policy:\s*/, '').replace(/;\s*upgrade-insecure-requests/, '');
}

async function qrSvg(text: string): Promise<string> {
  prepareZXingModule({ overrides: { wasmBinary: readFileSync(require.resolve('zxing-wasm/writer/zxing_writer.wasm')).buffer } as never });
  const r = await writeBarcode(text, { format: 'QRCode', scale: 8 } as never);
  return r.svg;
}

function eml(parts: { inlinePng: Buffer; attachPng: Buffer; pdf: Buffer }): string {
  const b64 = (b: Buffer) => b.toString('base64').replace(/.{76}/g, '$&\r\n');
  return [
    'From: "IT Service Desk" <helpdesk@qr-test.example>', 'To: jane@contoso.example', 'Subject: Action required: re-validate your mailbox',
    'Date: Sun, 29 Nov 2026 10:00:00 +0000', 'Message-ID: <qr-smoke@qr-test.example>', 'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="MIX"', '',
    '--MIX', 'Content-Type: multipart/related; boundary="REL"', '',
    '--REL', 'Content-Type: text/html; charset=utf-8', '', '<p>Scan the code below with your phone to keep your mailbox.</p><img src="cid:qr1@x">', '',
    '--REL', 'Content-Type: image/png; name="qr.png"', 'Content-Transfer-Encoding: base64', 'Content-ID: <qr1@x>', 'Content-Disposition: inline; filename="qr.png"', '', b64(parts.inlinePng), '',
    '--REL--', '',
    '--MIX', 'Content-Type: image/png; name="scan-me.png"', 'Content-Transfer-Encoding: base64', 'Content-Disposition: attachment; filename="scan-me.png"', '', b64(parts.attachPng), '',
    '--MIX', 'Content-Type: application/pdf; name="Mailbox-Notice.pdf"', 'Content-Transfer-Encoding: base64', 'Content-Disposition: attachment; filename="Mailbox-Notice.pdf"', '', b64(parts.pdf), '',
    '--MIX--', '',
  ].join('\r\n');
}

async function waitForServer(): Promise<void> {
  for (let i = 0; i < 120; i++) {
    try { if ((await fetch(ORIGIN)).ok) return; } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error('Vite dev server did not start');
}

async function main(): Promise<void> {
  const vite = spawn('npx', ['vite', '--port', String(PORT), '--strictPort', '--host', '127.0.0.1'], { stdio: ['ignore', 'pipe', 'pipe'], detached: true });
  let viteLog = '';
  vite.stdout.on('data', (d) => { viteLog += d; });
  vite.stderr.on('data', (d) => { viteLog += d; });
  const browser = await chromium.launch();
  try {
    await waitForServer();
    const [svgInline, svgPng, svgPdf] = await Promise.all([qrSvg(LINKS.inline), qrSvg(LINKS.png), qrSvg(LINKS.pdf)]);

    // Build the fixtures in a blank page: PNGs by screenshot, the PDF by printing (vector QR on page 2 only).
    const maker = await browser.newPage();
    const png = async (svg: string) => { await maker.setContent(`<body style="margin:0;background:#fff"><div id="q" style="display:inline-block;padding:32px;background:#fff">${svg}</div></body>`); return maker.locator('#q').screenshot(); };
    const inlinePng = await png(svgInline);
    const attachPng = await png(svgPng);
    await maker.setContent(`<html><body style="font-family:sans-serif">
      <h1>Mailbox notice</h1><p>Page 1 has no code.</p>
      <div style="break-before:page"><h2>Page 2</h2><img alt="" style="width:220px;height:220px" src="data:image/svg+xml;base64,${Buffer.from(svgPdf).toString('base64')}"></div></body></html>`);
    const pdf = await maker.pdf({ format: 'A4' });
    await maker.close();

    // The app page, served with the production CSP.
    const csp = productionCsp();
    const ctx = await browser.newContext();
    await ctx.route(`${ORIGIN}/`, async (route) => {
      const res = await route.fetch();
      await route.fulfill({ response: res, headers: { ...res.headers(), 'content-security-policy': csp } });
    });
    const page = await ctx.newPage();
    const violations: string[] = [];
    // The dev server injects one inline <script> (the @react-refresh preamble) that production never serves (index.html has
    // no inline script), so that single dev-only violation is expected; any other violation fails the test.
    page.on('console', (m) => {
      const t = m.text();
      if (/Content Security Policy|Refused to/i.test(t) && !/^Executing inline script violates/.test(t)) violations.push(t);
    });
    await page.goto(`${ORIGIN}/`);

    const raw = eml({ inlinePng, attachPng, pdf: Buffer.from(pdf) });
    const result = await page.evaluate(async (emlText) => {
      const { parseEmailFile } = await import('/src/lib/emailFile.ts' as string);
      const { qrFromFiles } = await import('/src/lib/qr.ts' as string);
      const parsed = await parseEmailFile(new File([emlText], 'message.eml', { type: 'message/rfc822' }));
      const scan = await qrFromFiles([...parsed.inlineImages, ...parsed.attachments]);
      return {
        attachments: parsed.attachments.map((f: File) => f.name), inline: parsed.inlineImages.map((f: File) => f.name),
        codes: scan.codes, scanned: scan.scanned, errors: scan.errors, engine: scan.engine,
      };
    }, raw);

    console.log(JSON.stringify(result, null, 2));
    const fail: string[] = [];
    const byText = (t: string) => result.codes.find((c: { text: string }) => c.text === t) as { source: string; page?: number } | undefined;
    if (!result.inline.length) fail.push('the inline cid: image was not extracted');
    if (!byText(LINKS.inline)) fail.push('inline cid: image QR not decoded');
    if (!byText(LINKS.png)) fail.push('PNG attachment QR not decoded');
    const p = byText(LINKS.pdf);
    if (!p) fail.push('PDF QR not decoded');
    else if (p.page !== 2) fail.push(`PDF QR reported on page ${p.page}, expected 2`);
    if (result.engine !== 'zxing') fail.push(`decoded by ${result.engine}, expected zxing (WebAssembly) under the production CSP`);
    if (result.errors.length) fail.push(`errors: ${result.errors.join('; ')}`);
    if (violations.length) fail.push(`CSP violations: ${violations.join(' | ')}`);
    if (fail.length) { console.error(`FAIL\n- ${fail.join('\n- ')}`); process.exitCode = 1; }
    else console.log('PASS: inline cid image, PNG attachment and PDF page 2 decoded by zxing under the production CSP');
  } catch (e) {
    console.error(e, `\n--- vite ---\n${viteLog.slice(-2000)}`);
    process.exitCode = 1;
  } finally {
    await browser.close();
    try { process.kill(-vite.pid!, 'SIGTERM'); } catch { /* already gone */ }
  }
}

void main();
