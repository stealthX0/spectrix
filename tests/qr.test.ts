import { describe, it, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { prepareZXingModule, writeBarcode } from 'zxing-wasm/writer';
import { MAX_QR_LINKS, isPdfBytes, qrCheck, qrFindings, qrLinks, qrUrlOf, type QrCode } from '../shared/phishing/qr';
import { QR_LIMITS, defaultDecoder, isQrImage, isQrPdf, qrFromImages, type QrDecoder } from '../src/lib/qr';
import { LINK_SOURCES, triageLinks, validateUrlRequest } from '../shared/phishing/urlTriage';
import { FINDING_DESCRIPTIONS } from '../shared/phishing/findingCatalogue';

const code = (text: string, source = 'scan.png', page?: number): QrCode => ({ text, source, ...(page ? { page } : {}) });

/** A real QR code as RGBA pixels: zxing's writer (local WASM, no network), scaled up with a quiet zone. */
let qrImage: (text: string) => Promise<ImageData>;
before(() => {
  const req = createRequire(import.meta.url);
  prepareZXingModule({ overrides: { wasmBinary: readFileSync(req.resolve('zxing-wasm/writer/zxing_writer.wasm')).buffer } as never });
  qrImage = async (text) => {
    const r = await writeBarcode(text, { format: 'QRCode' } as never);
    const { data, width, height } = r.symbol;
    const k = 8, pad = 4 * k, W = width * k + 2 * pad, H = height * k + 2 * pad;
    const px = new Uint8ClampedArray(W * H * 4).fill(255);
    for (let y = 0; y < height; y++) for (let x = 0; x < width; x++) {
      if (data[y * width + x] > 127) continue; // white module
      for (let dy = 0; dy < k; dy++) for (let dx = 0; dx < k; dx++) {
        const i = ((pad + y * k + dy) * W + pad + x * k + dx) * 4;
        px[i] = px[i + 1] = px[i + 2] = 0;
      }
    }
    return { data: px, width: W, height: H, colorSpace: 'srgb' } as ImageData;
  };
});

describe('W4: which decoded texts are links', () => {
  it('only http(s) URLs and www. hosts are followed; everything else is shown, never followed', () => {
    assert.equal(qrUrlOf('https://evil-qr.example.net/login?x=1'), 'https://evil-qr.example.net/login?x=1');
    assert.equal(qrUrlOf('www.evil-qr.net/a'), 'http://www.evil-qr.net/a');
    assert.equal(qrUrlOf('hxxps://evil-qr.net'), 'https://evil-qr.net/');
    for (const t of ['WIFI:S:office;T:WPA;P:secret;;', 'tel:+15551234', 'javascript:alert(1)', 'evil-qr.net', 'https://a b.net', '']) assert.equal(qrUrlOf(t), null, t);
  });

  it('dedupes, keeps where each came from, and caps the links', () => {
    const l = qrLinks([code('https://a-qr.net/x', 'mail.pdf', 2), code('https://a-qr.net/x', 'other.png'), code('tel:1')]);
    assert.deepEqual(l, [{ url: 'https://a-qr.net/x', source: 'mail.pdf, page 2', fragmentEmail: false }]);
    assert.equal(qrLinks(Array.from({ length: 50 }, (_, i) => code(`https://q${i}.net/`))).length, MAX_QR_LINKS);
  });

  it('PDF magic is found in the first 1 KB only', () => {
    assert.ok(isPdfBytes(new TextEncoder().encode('%PDF-1.7\n')));
    assert.ok(!isPdfBytes(new TextEncoder().encode(`${' '.repeat(2000)}%PDF-1.7`)));
    assert.ok(isQrPdf({ name: 'x.pdf', type: '' }) && isQrImage({ name: 'a.png', type: 'image/png' }));
    assert.ok(!isQrImage({ name: 'a.svg', type: 'image/svg+xml' }), 'SVG is a document, not pixels');
  });
});

describe('W4: findings and the check row', () => {
  it('a decoded URL is info; with "scan this code" wording it is a medium quishing finding; a malicious lookup is named', () => {
    const f = qrFindings([code('https://evil-qr.net/a'), code('WIFI:S:x;;')], { lureWording: true, verdicts: { 'https://evil-qr.net/a': 'malicious' } });
    const by = (id: string) => f.find((x) => x.id === id);
    assert.equal(by('qr_decoded_url')?.severity, 'info');
    assert.equal(by('qr_decoded_url')?.indicator?.value, 'https://evil-qr.net/a');
    assert.equal(by('qr_with_lure')?.severity, 'medium');
    assert.equal(by('qr_url_malicious')?.severity, 'high');
    assert.equal(by('qr_decoded_text')?.severity, 'info');
    assert.equal(qrFindings([code('https://evil-qr.net/a')], { lureWording: false }).some((x) => x.id === 'qr_with_lure'), false);
    assert.equal(qrFindings([code('just text')], { lureWording: true }).some((x) => x.id === 'qr_with_lure'), false, 'wording without a link is the content rule’s job');
    for (const id of ['qr_decoded_url', 'qr_with_lure', 'qr_url_malicious', 'qr_decoded_text', 'url_victim_email']) assert.ok(FINDING_DESCRIPTIONS[id], id);
  });

  it('the check row is never an empty clean result', () => {
    assert.equal(qrCheck({ status: 'not_applicable', codes: [], scanned: 0, errors: [] }).status, 'not_applicable');
    const failed = qrCheck({ status: 'complete', codes: [], scanned: 0, errors: ['a.png: the image could not be opened'] });
    assert.equal(failed.status, 'failed');
    assert.match(failed.detail!, /could not be opened/);
    const ok = qrCheck({ status: 'complete', codes: [code('https://x-qr.net/')], scanned: 2, errors: [] });
    assert.deepEqual([ok.status, ok.result], ['complete', '1 code, 1 link']);
    assert.equal(qrCheck({ status: 'complete', codes: [], scanned: 3, errors: [] }).result, 'no QR code found');
  });
});

describe('W4: decoding', () => {
  it('decodes a real QR code end to end (jsQR path: zxing’s bundled WASM URL does not resolve under Node)', async () => {
    const img = await qrImage('https://evil-qr.example.net/login#dmljdGltQGNvbnRvc28uY29t');
    const r = await defaultDecoder(img);
    assert.deepEqual(r.map((x) => x.text), ['https://evil-qr.example.net/login#dmljdGltQGNvbnRvc28uY29t']);
  });

  it('qrFromImages: caps images, reports unreadable and oversized files, and never stops at the first failure', async () => {
    const decode: QrDecoder = async (d) => (d.width === 1 ? [{ text: 'https://one-qr.net/', format: 'QRCode' }] : []);
    const bitmap = async (b: Blob) => (b.size === 0 ? null : ({ width: b.size === 1 ? 1 : 2, height: 1, data: new Uint8ClampedArray(4) } as ImageData));
    const blob = (n: number) => ({ size: n } as Blob);
    const big = { size: QR_LIMITS.bytes + 1 } as Blob;
    const r = await qrFromImages([{ name: 'empty.png', blob: blob(0) }, { name: 'qr.png', blob: blob(1) }, { name: 'huge.png', blob: big }, ...Array.from({ length: 15 }, (_, i) => ({ name: `p${i}.png`, blob: blob(2) }))], decode, bitmap);
    assert.deepEqual(r.codes, [{ text: 'https://one-qr.net/', source: 'qr.png', format: 'QRCode' }]);
    assert.ok(r.errors.some((e) => e.startsWith('empty.png')));
    assert.ok(r.errors.some((e) => e.startsWith('huge.png')));
    assert.ok(r.errors.some((e) => /more image\(s\) not scanned/.test(e)));
    assert.equal(r.scanned, QR_LIMITS.images - 2);
  });

  it('a decoder that throws is an error line for that file, not a crash', async () => {
    const r = await qrFromImages([{ name: 'bad.png', blob: { size: 3 } as Blob }], async () => { throw new Error('boom'); }, async () => ({ width: 1, height: 1, data: new Uint8ClampedArray(4) } as ImageData));
    assert.deepEqual(r.errors, ['bad.png: boom']);
  });
});

describe('W4: QR links in the link stage', () => {
  it('"qr" is an accepted link source, ranked up with its reason', () => {
    assert.ok(LINK_SOURCES.includes('qr'));
    const v = validateUrlRequest({ links: [{ url: 'https://evil-qr.net/a', sources: ['qr'] }, { url: 'https://plain-link.net/a', sources: ['anchor'] }] });
    assert.ok(v.ok);
    const t = triageLinks(v.value.links, v.value.context);
    const qr = t.items.find((i) => i.url === 'https://evil-qr.net/a')!;
    assert.ok(qr.reasons.some((r) => /QR code/.test(r)));
    assert.equal(t.items[0].url, 'https://evil-qr.net/a', 'a link the reader is told to scan ranks above an ordinary one');
  });
});
