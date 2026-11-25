/** Smaller containers: LNK strings, OneNote embedded files, TAR and gzip. Everything bounded, nothing executed. */
import { latin1 } from '../decode';
import type { Env } from '../env';
import { inflate } from '../inflate';
import { LIMITS } from '../limits';
import { nameHazards, safeName, safeSegment, HAZARD_LABEL } from '../names';
import { printableStrings } from './ole';

export function extractLnk(env: Env, entry: string, bytes: Uint8Array): void {
  env.addFact({ id: 'lnk-present', entry });
  // the target path, arguments and icon location are stored as ASCII and UTF-16 strings
  env.addText(entry, 'strings', printableStrings(bytes.subarray(0, 1_000_000), 4, 60_000));
}

const FDS = [0xe7, 0x16, 0xe3, 0xbd, 0x65, 0x26, 0x11, 0x45, 0xa4, 0xc4, 0x8d, 0x4d, 0x0b, 0x7a, 0x9e, 0xac];

/** OneNote: embedded files (FileDataStoreObject) become children; the strings carry the links. */
export async function extractOneNote(env: Env, entry: string, bytes: Uint8Array): Promise<void> {
  env.addText(entry, 'strings', printableStrings(bytes.subarray(0, 8 * 1024 * 1024), 6, 150_000));
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let kids = 0;
  outer: for (let i = 0; i + 36 < bytes.length; i++) {
    for (let k = 0; k < 16; k++) if (bytes[i + k] !== FDS[k]) continue outer;
    if (kids >= LIMITS.maxOneNoteFiles) { env.budget.trip('onenote-files', `More than ${LIMITS.maxOneNoteFiles} embedded files in the OneNote section; the rest were not opened.`); break; }
    if (env.budget.expired()) { env.notOpened(entry, 'time budget spent before every embedded file was read'); break; }
    const lo = dv.getUint32(i + 16, true), hi = dv.getUint32(i + 20, true);
    const start = i + 36;
    if (hi !== 0 || lo === 0 || start + lo > bytes.length) continue; // not a real file record
    if (lo > LIMITS.maxEntryBytes) { env.notOpened(entry, 'an embedded file is larger than the extraction limit'); i = start + lo - 1; continue; }
    kids++;
    await env.child(`onenote-embedded-${kids}.bin`, bytes.subarray(start, start + lo), 'file embedded in the OneNote section');
    i = start + lo - 1;
  }
  if (kids) env.addFact({ id: 'onenote-embedded', entry, detail: `${kids} embedded file(s)` });
}

const oct = (b: Uint8Array, o: number, n: number): number => { const s = latin1(b.subarray(o, o + n)).replace(/\0.*$/, '').trim(); return /^[0-7]+$/.test(s) ? parseInt(s, 8) : NaN; };
const str = (b: Uint8Array, o: number, n: number): string => latin1(b.subarray(o, o + n)).replace(/\0.*$/s, '');

/** True when the bytes are a ustar/pax or old-style TAR with a valid first header checksum. */
export function looksLikeTar(b: Uint8Array): boolean {
  if (b.length < 512) return false;
  const stored = oct(b, 148, 8);
  if (!Number.isFinite(stored)) return false;
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 32 : b[i];
  return sum === stored;
}

export async function extractTar(env: Env, entry: string, bytes: Uint8Array): Promise<void> {
  let p = 0;
  let n = 0;
  let zeros = 0;
  while (p + 512 <= bytes.length && n < LIMITS.maxEntriesPerArchive) {
    if (env.budget.expired()) return;
    const h = bytes.subarray(p, p + 512);
    if (h.every((x) => x === 0)) { if (++zeros >= 2) break; p += 512; continue; }
    zeros = 0;
    const size = oct(h, 124, 12);
    if (!Number.isFinite(size)) { env.notOpened(entry, 'TAR header is damaged'); return; }
    const type = String.fromCharCode(h[156] || 48);
    const prefix = str(h, 345, 155);
    const name = (prefix ? `${prefix}/` : '') + str(h, 0, 100);
    p += 512;
    if (type === '0' && size > 0) {
      n++;
      for (const hz of nameHazards(name)) env.addFact({ id: 'name-hazard', entry, detail: `${safeName(name, 120)}: ${HAZARD_LABEL[hz]}`, data: { hazard: hz } });
      if (size > LIMITS.maxEntryBytes || p + size > bytes.length) { env.notOpened(`${entry} › ${safeSegment(name, 120)}`, size > LIMITS.maxEntryBytes ? 'larger than the extraction limit' : 'data runs past the end of the file'); }
      else if (env.budget.bytes + size > LIMITS.maxTotalBytes) { env.budget.trip('total-bytes', 'Total extraction limit reached inside a TAR file.'); env.notOpened(`${entry} › ${safeSegment(name, 120)}`, 'the total extraction limit was reached'); }
      else { env.budget.bytes += size; await env.child(name, bytes.subarray(p, p + size), 'TAR entry'); }
    } else if (type !== '5' && type !== '0') env.addFact({ id: 'tar-special', entry, detail: `${type}: ${safeName(name, 80)}` });
    p += Math.ceil(size / 512) * 512;
  }
}

export async function extractGzip(env: Env, entry: string, bytes: Uint8Array, name: string): Promise<void> {
  const room = LIMITS.maxTotalBytes - env.budget.bytes;
  const ratioCap = Math.max(LIMITS.ratioFloorBytes, bytes.length * LIMITS.maxRatio);
  const cap = Math.min(LIMITS.maxEntryBytes, room, ratioCap);
  if (cap <= 0) { env.budget.trip('total-bytes', 'Total extraction limit reached.'); env.notOpened(entry, 'the total extraction limit was reached'); return; }
  const r = await inflate(bytes, 'gzip', cap);
  if (!r.ok) { env.notOpened(entry, `gzip data could not be inflated (${r.error})`); return; }
  if (r.truncated) {
    env.budget.bytes += r.bytes.length; // the work was done: it counts toward the total even though the result is dropped
    const bomb = ratioCap <= Math.min(LIMITS.maxEntryBytes, room);
    env.budget.trip(bomb ? 'ratio' : 'entry-bytes', bomb ? `A gzip file inflated past ${LIMITS.maxRatio}:1.` : 'A gzip file was larger than the extraction limit.');
    env.addFact({ id: bomb ? 'zip-bomb' : 'oversize', entry, detail: 'gzip' });
    env.notOpened(entry, bomb ? `inflated past a ${LIMITS.maxRatio}:1 ratio (decompression bomb)` : 'larger than the extraction limit');
    return;
  }
  env.budget.bytes += r.bytes.length;
  await env.child(name.replace(/\.(?:tgz|gz)$/i, (m) => (m.toLowerCase() === '.tgz' ? '.tar' : '')) || 'content', r.bytes, 'gzip content');
}
