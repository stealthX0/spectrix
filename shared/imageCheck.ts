/**
 * Screenshot validation (pure). A screenshot comes from a hostile page's browser session, so it is only accepted as a
 * PNG, JPEG or WebP whose magic bytes and header agree, within byte and pixel caps. SVG (which can carry script), HTML
 * and anything else is refused. The app renders an accepted image through <img src="data:…"> only.
 */

export type ImageMime = 'image/png' | 'image/jpeg' | 'image/webp';

export const IMAGE_LIMITS = { maxBytes: 1_500_000, maxSide: 8000, maxPixels: 40_000_000 } as const;

export type ImageCheck =
  | { ok: true; mime: ImageMime; width: number; height: number; bytes: number }
  | { ok: false; reason: string };

export function decodeBase64(b64: string, maxBytes: number): Uint8Array | null {
  const s = b64.replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4 !== 0) return null;
  if ((s.length / 4) * 3 > maxBytes + 3) return null;
  try {
    const bin = atob(s);
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
}

const u16be = (b: Uint8Array, o: number) => (b[o] << 8) | b[o + 1];
const u32be = (b: Uint8Array, o: number) => ((b[o] << 24) >>> 0) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3];
const u24le = (b: Uint8Array, o: number) => b[o] | (b[o + 1] << 8) | (b[o + 2] << 16);

function jpegSize(b: Uint8Array): { width: number; height: number } | null {
  let o = 2;
  while (o + 9 < b.length) {
    if (b[o] !== 0xff) return null;
    const marker = b[o + 1];
    if (marker === 0xd8 || (marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) { o += 2; continue; }
    const len = u16be(b, o + 2);
    if (len < 2) return null;
    if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc) {
      return { height: u16be(b, o + 5), width: u16be(b, o + 7) };
    }
    o += 2 + len;
  }
  return null;
}

function sizeOf(b: Uint8Array): { mime: ImageMime; width: number; height: number } | null {
  if (b.length >= 24 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47 && b[4] === 0x0d && b[5] === 0x0a && b[6] === 0x1a && b[7] === 0x0a
    && String.fromCharCode(...b.slice(12, 16)) === 'IHDR') {
    return { mime: 'image/png', width: u32be(b, 16), height: u32be(b, 20) };
  }
  if (b.length >= 12 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) {
    const s = jpegSize(b);
    return s ? { mime: 'image/jpeg', ...s } : null;
  }
  if (b.length >= 30 && String.fromCharCode(...b.slice(0, 4)) === 'RIFF' && String.fromCharCode(...b.slice(8, 12)) === 'WEBP') {
    const chunk = String.fromCharCode(...b.slice(12, 16));
    if (chunk === 'VP8 ' && b[23] === 0x9d && b[24] === 0x01 && b[25] === 0x2a) return { mime: 'image/webp', width: (b[26] | (b[27] << 8)) & 0x3fff, height: (b[28] | (b[29] << 8)) & 0x3fff };
    if (chunk === 'VP8L' && b[20] === 0x2f) {
      const bits = b[21] | (b[22] << 8) | (b[23] << 16) | (b[24] << 24);
      return { mime: 'image/webp', width: (bits & 0x3fff) + 1, height: ((bits >>> 14) & 0x3fff) + 1 };
    }
    if (chunk === 'VP8X') return { mime: 'image/webp', width: u24le(b, 24) + 1, height: u24le(b, 27) + 1 };
  }
  return null;
}

export function checkImageBytes(bytes: Uint8Array, limits: { maxBytes?: number } = {}): ImageCheck {
  const maxBytes = limits.maxBytes ?? IMAGE_LIMITS.maxBytes;
  if (bytes.length === 0) return { ok: false, reason: 'empty image' };
  if (bytes.length > maxBytes) return { ok: false, reason: `image larger than ${Math.round(maxBytes / 1000)} KB` };
  const s = sizeOf(bytes);
  if (!s) return { ok: false, reason: 'not a PNG, JPEG or WebP image' };
  if (!s.width || !s.height || s.width > IMAGE_LIMITS.maxSide || s.height > IMAGE_LIMITS.maxSide || s.width * s.height > IMAGE_LIMITS.maxPixels) {
    return { ok: false, reason: `image dimensions out of range (${s.width}×${s.height})` };
  }
  return { ok: true, mime: s.mime, width: s.width, height: s.height, bytes: bytes.length };
}

/** Validates a base64 screenshot; returns the checked image with a data: URI the app may put in an <img>. */
export function checkScreenshot(b64: unknown, limits: { maxBytes?: number } = {}): (ImageCheck & { ok: true; dataUri: string }) | { ok: false; reason: string } {
  if (typeof b64 !== 'string' || !b64) return { ok: false, reason: 'no screenshot' };
  const bytes = decodeBase64(b64, limits.maxBytes ?? IMAGE_LIMITS.maxBytes);
  if (!bytes) return { ok: false, reason: 'screenshot is not valid base64 or is too large' };
  const c = checkImageBytes(bytes, limits);
  if (!c.ok) return c;
  return { ...c, dataUri: `data:${c.mime};base64,${b64.replace(/\s+/g, '')}` };
}
