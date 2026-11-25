/**
 * OLE / Compound File Binary reader (legacy Office, vbaProject.bin, MSI). Every loop is bounded by the file's own sector
 * count and visited-sets, so a hostile or cyclic file cannot hang or over-allocate. Nothing is executed.
 */
export interface CfbEntry {
  /** 0 root, 1 storage, 2 stream (the spec's 5, 1, 2). */
  kind: 'root' | 'storage' | 'stream';
  name: string;
  /** Slash-joined path from the root, e.g. "Macros/VBA/dir". */
  path: string;
  size: number;
  start: number;
}
export interface Cfb {
  entries: CfbEntry[];
  /** A stream's bytes, or null (not a stream, damaged, or the read budget is spent: see `readCapped`). */
  read(e: CfbEntry): Uint8Array | null;
  problems: string[];
  /** True once reads were refused because the bytes copied out passed the read budget (many entries sharing one chain). */
  readCapped(): boolean;
}

const MAGIC = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const u16 = (b: Uint8Array, o: number) => (o + 2 <= b.length ? b[o] | (b[o + 1] << 8) : 0);
const u32 = (b: Uint8Array, o: number) => (o + 4 <= b.length ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0 : 0);
const ENDOFCHAIN = 0xfffffffe;
const FREESECT = 0xffffffff;

/** Bytes copied out of one compound file, all reads together: a few times the file, so entries that share one sector chain cannot multiply the work. */
export const cfbReadBudget = (fileBytes: number): number => 2 * fileBytes + 16 * 1024 * 1024;

export function parseCfb(b: Uint8Array, maxEntries = 4000, readBudget: number = cfbReadBudget(b.length)): Cfb | { error: string } {
  if (b.length < 512 || !MAGIC.every((v, i) => b[i] === v)) return { error: 'not an OLE compound file' };
  const shift = u16(b, 0x1e);
  const miniShift = u16(b, 0x20);
  if (shift !== 9 && shift !== 12) return { error: `unsupported sector size (2^${shift})` };
  if (miniShift !== 6) return { error: 'unsupported mini sector size' };
  const ssz = 1 << shift, mssz = 1 << miniShift;
  const maxSectors = Math.floor(b.length / ssz) + 2;
  const sectorOff = (id: number) => (id + 1) * ssz;
  const sector = (id: number): Uint8Array | null => {
    const o = sectorOff(id);
    return id < maxSectors && o + ssz <= b.length ? b.subarray(o, o + ssz) : null;
  };
  const problems: string[] = [];

  // FAT: sector ids listed in the header's DIFAT, then in DIFAT sectors
  // a hostile DIFAT can list one FAT sector many times; each sector is used once, so the FAT stays within the file's size
  const fatIds: number[] = [];
  const fatSeen = new Set<number>();
  const addFat = (id: number) => { if (id !== FREESECT && id !== ENDOFCHAIN && !fatSeen.has(id)) { fatSeen.add(id); fatIds.push(id); } };
  for (let i = 0; i < 109; i++) addFat(u32(b, 0x4c + i * 4));
  let difat = u32(b, 0x44);
  for (let n = u32(b, 0x48), guard = 0; n > 0 && difat !== ENDOFCHAIN && difat !== FREESECT && guard < maxSectors; n--, guard++) {
    const s = sector(difat);
    if (!s) { problems.push('DIFAT chain is damaged'); break; }
    for (let i = 0; i < ssz / 4 - 1; i++) addFat(u32(s, i * 4));
    difat = u32(s, ssz - 4);
  }
  const fat: number[] = [];
  for (const id of fatIds.slice(0, maxSectors)) {
    const s = sector(id);
    if (!s) { problems.push('a FAT sector lies outside the file'); continue; }
    for (let i = 0; i < ssz / 4; i++) fat.push(u32(s, i * 4));
  }

  const chain = (start: number, table: number[], limit: number): number[] => {
    const out: number[] = [];
    const seen = new Set<number>();
    for (let id = start; id !== ENDOFCHAIN && id !== FREESECT && out.length < limit; id = table[id] ?? ENDOFCHAIN) {
      if (seen.has(id) || id >= table.length) { problems.push('a sector chain loops or leaves the table'); break; }
      seen.add(id);
      out.push(id);
    }
    return out;
  };
  const readChain = (start: number, size: number | null): Uint8Array => {
    const ids = chain(start, fat, size === null ? maxSectors : Math.min(maxSectors, Math.ceil(size / ssz)));
    const out = new Uint8Array(ids.length * ssz);
    let o = 0;
    for (const id of ids) { const s = sector(id); if (!s) break; out.set(s, o); o += ssz; }
    return size === null ? out.subarray(0, o) : out.subarray(0, Math.min(o, size));
  };

  // Directory
  const dirBytes = readChain(u32(b, 0x30), null);
  const count = Math.min(Math.floor(dirBytes.length / 128), maxEntries);
  interface Raw { name: string; type: number; left: number; right: number; child: number; start: number; size: number }
  const raws: Raw[] = [];
  for (let i = 0; i < count; i++) {
    const o = i * 128;
    const nchars = Math.max(0, Math.floor(Math.min(u16(dirBytes, o + 0x40), 64) / 2) - 1);
    let name = '';
    for (let k = 0; k < nchars; k++) { const c = u16(dirBytes, o + k * 2); if (c === 0) break; name += String.fromCharCode(c); }
    raws.push({ name, type: dirBytes[o + 0x42], left: u32(dirBytes, o + 0x44), right: u32(dirBytes, o + 0x48), child: u32(dirBytes, o + 0x4c), start: u32(dirBytes, o + 0x74), size: u32(dirBytes, o + 0x78) });
  }
  if (!raws.length || raws[0].type !== 5) return { error: 'the directory has no root entry' };

  const entries: CfbEntry[] = [{ kind: 'root', name: raws[0].name, path: '', size: raws[0].size, start: raws[0].start }];
  const visited = new Set<number>([0]);
  const walk = (id: number, prefix: string, depth: number): void => {
    // iterative over siblings with an explicit stack: the sibling tree can be deep and is attacker-shaped
    const stack: number[] = [];
    let cur = id;
    while ((cur !== FREESECT && cur < raws.length) || stack.length) {
      while (cur !== FREESECT && cur < raws.length && !visited.has(cur) && stack.length < 5000) { stack.push(cur); visited.add(cur); cur = raws[cur].left; }
      const n = stack.pop();
      if (n === undefined) break;
      const r = raws[n];
      if (r.type === 1 || r.type === 2) {
        const path = prefix ? `${prefix}/${r.name}` : r.name;
        entries.push({ kind: r.type === 1 ? 'storage' : 'stream', name: r.name, path, size: r.size, start: r.start });
        if (r.type === 1 && r.child !== FREESECT && depth < 20) walk(r.child, path, depth + 1);
      }
      cur = r.right;
    }
  };
  walk(raws[0].child, '', 0);

  // Mini stream (streams below the cutoff live inside the root entry's stream)
  const cutoff = u32(b, 0x38) || 4096;
  const miniFat: number[] = [];
  const mfStart = u32(b, 0x3c);
  if (mfStart !== ENDOFCHAIN && mfStart !== FREESECT) {
    const mf = readChain(mfStart, null);
    for (let i = 0; i + 4 <= mf.length; i += 4) miniFat.push(u32(mf, i));
  }
  let miniStream: Uint8Array | null = null;
  // one copy per chain: entries that share a start sector share the bytes, and every copy draws on the read budget
  const chainCache = new Map<number, { asked: number; bytes: Uint8Array }>();
  let copied = 0;
  let capped = false;
  const spend = (n: number): boolean => {
    if (copied + n > readBudget) { if (!capped) { capped = true; problems.push('streams share sector chains; reading stopped at the read limit'); } return false; }
    copied += n;
    return true;
  };
  const read = (e: CfbEntry): Uint8Array | null => {
    if (e.kind !== 'stream') return null;
    if (e.size > b.length) return null;
    if (e.size >= cutoff) {
      const have = chainCache.get(e.start);
      if (have && have.asked >= e.size) return have.bytes.subarray(0, Math.min(have.bytes.length, e.size));
      if (!spend(e.size - (have?.asked ?? 0))) return null;
      const bytes = readChain(e.start, e.size);
      chainCache.set(e.start, { asked: e.size, bytes });
      return bytes;
    }
    if (!spend(e.size)) return null;
    miniStream ??= readChain(raws[0].start, raws[0].size);
    const ids = chain(e.start, miniFat, Math.floor(miniStream.length / mssz) + 2);
    const out = new Uint8Array(ids.length * mssz);
    let o = 0;
    for (const id of ids) {
      const off = id * mssz;
      if (off + mssz > miniStream.length) break;
      out.set(miniStream.subarray(off, off + mssz), o);
      o += mssz;
    }
    return out.subarray(0, Math.min(o, e.size));
  };
  return { entries, read, problems, readCapped: () => capped };
}
