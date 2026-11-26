/**
 * ZIP reading for content analysis: the central directory (with ZIP64 sizes), then entries one at a time, capped.
 * Nothing is written anywhere; names are untrusted and only ever flagged and displayed as text.
 */
import { inflate } from './inflate';
import { LIMITS, type Budget } from './limits';
import { nameHazards, type NameHazard } from './names';

export interface ZipEntry {
  index: number;
  name: string;
  method: number;
  encrypted: boolean;
  csize: number;
  usize: number;
  offset: number;
  hazards: NameHazard[];
  duplicate: boolean;
}
export interface ZipDir { entries: ZipEntry[]; total: number; cut: boolean; problems: string[] }

const u16 = (b: Uint8Array, o: number) => (o >= 0 && o + 2 <= b.length ? b[o] | (b[o + 1] << 8) : 0);
const u32 = (b: Uint8Array, o: number) => (o >= 0 && o + 4 <= b.length ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0 : 0);
const u64 = (b: Uint8Array, o: number) => u32(b, o) + u32(b, o + 4) * 2 ** 32;
const latin1 = new TextDecoder('latin1');
const utf8 = new TextDecoder('utf-8');

/** Offset of the end-of-central-directory record in the last 64 KiB, or -1. */
function findEocd(b: Uint8Array): number {
  for (let i = b.length - 22; i >= Math.max(0, b.length - 22 - 65_535); i--) {
    if (b[i] === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 0x05 && b[i + 3] === 0x06) return i;
  }
  return -1;
}

/**
 * A ZIP archive appended to another file (a PDF or an executable followed by a zip: a polyglot or a self-extractor).
 * Returns where the archive starts, or null when the tail holds no valid archive. With offsets relative to the archive
 * (cat a.pdf b.zip) it is the bytes from `start` on; with offsets counted from the file start (self-extractors,
 * `absolute`) the whole buffer is read as the archive.
 */
export function findAppendedZip(b: Uint8Array): { start: number; absolute: boolean } | null {
  if (b.length < 22 + 30) return null;
  const eocd = findEocd(b);
  if (eocd < 0) return null;
  const cdSize = u32(b, eocd + 12), cdOff = u32(b, eocd + 16);
  const cdStart = eocd - cdSize;
  if (cdSize === 0 || cdStart < 0 || u32(b, cdStart) !== 0x02014b50) return null;
  const shift = cdStart - cdOff; // > 0 when the archive's own offsets start at its first byte
  const first = u32(b, cdStart + 42);
  for (const base of shift > 0 ? [shift, 0] : [0]) {
    const local = base + first;
    if (u32(b, local) === 0x04034b50) {
      // relative offsets: the archive is the bytes from `base` on; absolute offsets: it must be read in place
      return base > 0 ? { start: base, absolute: false } : { start: local, absolute: true };
    }
  }
  return null;
}

/** The byte range an entry's local header and data occupy, for overlap checks; null when the header is missing. */
export function entryRange(b: Uint8Array, e: ZipEntry): [number, number] | null {
  if (u32(b, e.offset) !== 0x04034b50) return null;
  return [e.offset, e.offset + 30 + u16(b, e.offset + 26) + u16(b, e.offset + 28) + e.csize];
}

export function readZipDirectory(b: Uint8Array, maxEntries: number = LIMITS.maxEntriesPerArchive): ZipDir | null {
  const eocd = findEocd(b);
  if (eocd < 0) return null;
  const problems: string[] = [];
  let total = u16(b, eocd + 10);
  let p = u32(b, eocd + 16);
  if (total === 0xffff || p === 0xffffffff) {
    const loc = eocd - 20;
    if (loc >= 0 && u32(b, loc) === 0x07064b50) {
      const z = u64(b, loc + 8);
      if (u32(b, z) === 0x06064b50) { total = u64(b, z + 32); p = u64(b, z + 48); }
      else problems.push('ZIP64 end record not found');
    }
  }
  if (p >= b.length) return { entries: [], total, cut: false, problems: [...problems, 'The central directory starts past the end of the file (truncated or corrupt).'] };

  const entries: ZipEntry[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < total && i < maxEntries; i++) {
    if (p + 46 > b.length || u32(b, p) !== 0x02014b50) { problems.push('The central directory is damaged or cut short.'); break; }
    const flags = u16(b, p + 8);
    const method = u16(b, p + 10);
    let csize = u32(b, p + 20), usize = u32(b, p + 24);
    const nlen = u16(b, p + 28), xlen = u16(b, p + 30), clen = u16(b, p + 32);
    let offset = u32(b, p + 42);
    if (p + 46 + nlen + xlen + clen > b.length) { problems.push('A directory record runs past the end of the file.'); break; }
    if (csize === 0xffffffff || usize === 0xffffffff || offset === 0xffffffff) {
      // ZIP64 extra field (id 1): the 64-bit values appear in this order, only for the fields that overflowed
      let x = p + 46 + nlen;
      const xend = x + xlen;
      while (x + 4 <= xend) {
        const id = u16(b, x), len = u16(b, x + 2);
        if (id === 1) {
          let q = x + 4;
          if (usize === 0xffffffff) { usize = u64(b, q); q += 8; }
          if (csize === 0xffffffff) { csize = u64(b, q); q += 8; }
          if (offset === 0xffffffff) offset = u64(b, q);
          break;
        }
        x += 4 + len;
      }
    }
    const raw = b.subarray(p + 46, p + 46 + nlen);
    const name = flags & 0x800 ? utf8.decode(raw) : latin1.decode(raw);
    const key = name.replace(/\\/g, '/').toLowerCase();
    const duplicate = seen.has(key);
    seen.add(key);
    entries.push({ index: i, name, method, encrypted: !!(flags & 1), csize, usize, offset, hazards: nameHazards(name), duplicate });
    p += 46 + nlen + xlen + clen;
  }
  // cut means "stopped at the cap"; a directory that ends early is damage, reported in `problems`
  return { entries, total, cut: entries.length >= maxEntries && total > entries.length, problems };
}

export type EntryRead = { ok: true; bytes: Uint8Array; mismatch: boolean; /** Inflated far past the size its header declares. */ lying?: boolean } | { ok: false; reason: string; bomb?: boolean };

/** True when output this size is far beyond what the header declared: a lying header, a decompression-bomb technique. */
const liesAboutSize = (declared: number, actual: number): boolean => actual > Math.max(LIMITS.ratioFloorBytes, declared * LIMITS.maxRatio);

/** Reads one entry's bytes. The result is bounded by the entry cap, the total cap and the ratio ceiling, in that order of strictness. */
export async function readZipEntry(b: Uint8Array, e: ZipEntry, budget: Budget): Promise<EntryRead> {
  if (e.encrypted) return { ok: false, reason: 'encrypted entry (password protected)' };
  if (e.method !== 0 && e.method !== 8) return { ok: false, reason: `compression method ${e.method} is not supported` };
  if (u32(b, e.offset) !== 0x04034b50) return { ok: false, reason: 'the entry header is missing (truncated or corrupt)' };
  const start = e.offset + 30 + u16(b, e.offset + 26) + u16(b, e.offset + 28);
  const end = start + e.csize;
  if (end > b.length) return { ok: false, reason: 'the entry data runs past the end of the file (truncated or corrupt)' };

  const room = LIMITS.maxTotalBytes - budget.bytes;
  if (room <= 0) { budget.trip('total-bytes', `More than ${Math.round(LIMITS.maxTotalBytes / 1048576)} MB would be extracted in total.`); return { ok: false, reason: 'the total extraction limit was reached' }; }
  const limit = Math.min(LIMITS.maxEntryBytes, room);

  if (e.usize > LIMITS.ratioFloorBytes && e.csize > 0 && e.usize / e.csize > LIMITS.maxRatio) {
    budget.trip('ratio', `An entry claims a compression ratio above ${LIMITS.maxRatio}:1.`);
    return { ok: false, reason: `compression ratio above ${LIMITS.maxRatio}:1 (possible decompression bomb)`, bomb: true };
  }
  if (e.usize > limit) {
    budget.trip(e.usize > LIMITS.maxEntryBytes ? 'entry-bytes' : 'total-bytes', `An entry of ${Math.round(e.usize / 1048576)} MB was not extracted.`);
    return { ok: false, reason: 'larger than the extraction limit' };
  }
  const data = b.subarray(start, end);
  if (e.method === 0) { budget.bytes += data.length; return { ok: true, bytes: data, mismatch: e.usize !== data.length }; }

  // A lying header cannot make us inflate past the ratio cap: that cap, not the declared size, bounds the output.
  const ratioCap = Math.max(LIMITS.ratioFloorBytes, e.csize * LIMITS.maxRatio);
  const cap = Math.min(limit, ratioCap);
  const r = await inflate(data, 'deflate-raw', cap);
  if (!r.ok) return { ok: false, reason: `could not be inflated (${r.error})` };
  // every inflated byte counts toward the total, kept or not: the work was done either way
  budget.bytes += r.bytes.length;
  if (r.truncated) {
    if (ratioCap <= limit) {
      budget.trip('ratio', `An entry inflated past ${LIMITS.maxRatio}:1.`);
      return { ok: false, reason: `inflated past a ${LIMITS.maxRatio}:1 ratio (decompression bomb)`, bomb: true };
    }
    if (liesAboutSize(e.usize, r.bytes.length)) {
      budget.trip('ratio', 'An entry inflated far past the size its header declares.');
      return { ok: false, reason: `inflates far past its declared size of ${e.usize} bytes (decompression bomb)`, bomb: true };
    }
    budget.trip('entry-bytes', 'An entry was larger than the extraction limit.');
    return { ok: false, reason: 'larger than the extraction limit' };
  }
  return { ok: true, bytes: r.bytes, mismatch: e.usize !== r.bytes.length, ...(liesAboutSize(e.usize, r.bytes.length) ? { lying: true } : {}) };
}
