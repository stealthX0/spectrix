/** Text decoding with BOM and encoding handling, and small byte helpers. Pure. */

export interface Decoded { text: string; encoding: 'utf-8' | 'utf-16le' | 'utf-16be' | 'latin1'; /** True when the text was cut at `maxChars`. */ cut?: boolean }

export function decodeText(b: Uint8Array, maxChars = 1_000_000): Decoded {
  const cut = b.subarray(0, Math.min(b.length, maxChars * 3 + 4));
  let r: Decoded;
  if (cut[0] === 0xef && cut[1] === 0xbb && cut[2] === 0xbf) r = { text: new TextDecoder('utf-8').decode(cut.subarray(3)), encoding: 'utf-8' };
  else if (cut[0] === 0xff && cut[1] === 0xfe) r = { text: new TextDecoder('utf-16le').decode(cut.subarray(2)), encoding: 'utf-16le' };
  else if (cut[0] === 0xfe && cut[1] === 0xff) r = { text: new TextDecoder('utf-16be').decode(cut.subarray(2)), encoding: 'utf-16be' };
  else {
    // UTF-16 without a BOM: every other byte is zero in mostly-ASCII text
    let evenZero = 0, oddZero = 0;
    const n = Math.min(cut.length, 2000);
    for (let i = 0; i < n; i++) if (cut[i] === 0) { if (i % 2) oddZero++; else evenZero++; }
    if (n >= 8 && oddZero > n * 0.3 && evenZero < n * 0.05) r = { text: new TextDecoder('utf-16le').decode(cut), encoding: 'utf-16le' };
    else if (n >= 8 && evenZero > n * 0.3 && oddZero < n * 0.05) r = { text: new TextDecoder('utf-16be').decode(cut), encoding: 'utf-16be' };
    else {
      try { r = { text: new TextDecoder('utf-8', { fatal: true }).decode(cut), encoding: 'utf-8' }; }
      catch { r = { text: new TextDecoder('latin1').decode(cut), encoding: 'latin1' }; }
    }
  }
  return r.text.length > maxChars || b.length > cut.length ? { ...r, text: r.text.slice(0, maxChars), cut: true } : r;
}

/** True for UTF-16 text: a BOM, or the alternating zero bytes of mostly-ASCII text. */
export function looksLikeUtf16(b: Uint8Array): boolean {
  if ((b[0] === 0xff && b[1] === 0xfe) || (b[0] === 0xfe && b[1] === 0xff)) return true;
  let even = 0, odd = 0;
  const n = Math.min(b.length, 2000);
  for (let i = 0; i < n; i++) if (b[i] === 0) { if (i % 2) odd++; else even++; }
  return n >= 8 && ((odd > n * 0.3 && even < n * 0.05) || (even > n * 0.3 && odd < n * 0.05));
}

/** True for valid UTF-8 text with non-ASCII characters (Cyrillic, CJK, accented Latin) and no stray control bytes. */
export function looksLikeUtf8Text(b: Uint8Array): boolean {
  const n = Math.min(b.length, 4096);
  if (n < 8) return false;
  let text: string;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(b.subarray(0, n), { stream: true }); } catch { return false; } // stream: a cut multi-byte tail is fine
  let ctl = 0;
  for (let i = 0; i < text.length; i++) { const c = text.charCodeAt(i); if (c < 32 && c !== 9 && c !== 10 && c !== 13) ctl++; }
  return ctl === 0;
}

export const latin1 = (b: Uint8Array): string => new TextDecoder('latin1').decode(b);

export function hexToBytes(hex: string, maxBytes: number): Uint8Array {
  const clean = hex.replace(/[^0-9a-fA-F]/g, '');
  const n = Math.min(Math.floor(clean.length / 2), maxBytes);
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}

/** Short, single-line, escaped excerpt around an index (evidence). Plain text only. */
export function excerptAt(text: string, index: number, length = 0, radius = 60): string {
  const from = Math.max(0, index - 20);
  const to = Math.min(text.length, index + Math.max(length, 1) + radius);
  // eslint-disable-next-line no-control-regex
  const s = text.slice(from, to).replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]+/g, ' ').replace(/\s+/g, ' ').trim();
  return `${from > 0 ? '…' : ''}${s.slice(0, 160)}${to < text.length ? '…' : ''}`;
}
