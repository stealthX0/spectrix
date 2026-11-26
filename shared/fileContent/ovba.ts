/**
 * MS-OVBA: decompress VBA streams and read the project's `dir` stream, so macro SOURCE can be read (never run).
 * Spec: [MS-OVBA] 2.4.1 (compression) and 2.3.4.2 (dir stream). Output is capped; malformed input returns what was
 * decoded so far or null, never throws.
 */
const u16 = (b: Uint8Array, o: number) => (o + 2 <= b.length ? b[o] | (b[o + 1] << 8) : 0);
const u32 = (b: Uint8Array, o: number) => (o + 4 <= b.length ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0 : 0);

export function decompressOvba(data: Uint8Array, offset = 0, maxOut = 4 * 1024 * 1024): Uint8Array | null {
  if (offset >= data.length || data[offset] !== 0x01) return null;
  const limit = Math.min(maxOut, 16 * 1024 * 1024);
  // grown as needed (a module is usually a few KB): no up-front allocation of the whole cap per call
  let out = new Uint8Array(Math.min(limit, Math.max(4096, (data.length - offset) * 4)));
  const room = (n: number): boolean => {
    if (n <= out.length) return true;
    if (out.length >= limit) return false;
    const next = new Uint8Array(Math.min(limit, Math.max(n, out.length * 2)));
    next.set(out);
    out = next;
    return true;
  };
  let o = 0;
  let p = offset + 1;
  while (p + 2 <= data.length) {
    const header = u16(data, p);
    if (((header >> 12) & 7) !== 3) break; // not a chunk header: end of the container
    const chunkEnd = Math.min(data.length, p + (header & 0x0fff) + 3);
    const compressed = (header >> 15) & 1;
    p += 2;
    const chunkStart = o;
    if (!compressed) {
      for (let i = 0; i < 4096 && p < chunkEnd && room(o + 1); i++) out[o++] = data[p++];
      continue;
    }
    while (p < chunkEnd && room(o + 1)) {
      const flags = data[p++];
      for (let bit = 0; bit < 8 && p < chunkEnd; bit++) {
        if (!((flags >> bit) & 1)) { if (!room(o + 1)) return out.subarray(0, o); out[o++] = data[p++]; continue; }
        if (p + 2 > chunkEnd) return out.subarray(0, o);
        const token = u16(data, p);
        p += 2;
        const diff = o - chunkStart;
        const bitCount = Math.max(Math.ceil(Math.log2(Math.max(diff, 1))), 4);
        const lengthMask = 0xffff >> bitCount;
        const length = (token & lengthMask) + 3;
        const off = ((token & ~lengthMask & 0xffff) >> (16 - bitCount)) + 1;
        if (off > o - chunkStart) return out.subarray(0, o);
        room(o + length);
        for (let i = 0; i < length && o < out.length; i++, o++) out[o] = out[o - off];
      }
    }
  }
  return out.subarray(0, o);
}

export interface VbaModule { name: string; streamName: string; offset: number }

/** Reads the module list from a decompressed `dir` stream. Generic (id, size, data) records, with PROJECTVERSION's extra 2 bytes. */
export function parseVbaDir(dir: Uint8Array): VbaModule[] {
  const mods: VbaModule[] = [];
  let cur: VbaModule | null = null;
  let p = 0;
  for (let guard = 0; p + 6 <= dir.length && guard < 20_000; guard++) {
    const id = u16(dir, p);
    const size = u32(dir, p + 2);
    p += 6;
    if (id === 0x0009) { p += 4 + 2; continue; } // PROJECTVERSION: Reserved(4) = size, VersionMajor(4), VersionMinor(2)
    if (size > dir.length - p) break;
    const data = dir.subarray(p, p + size);
    if (id === 0x0019) { cur = { name: latin(data), streamName: '', offset: 0 }; mods.push(cur); }
    else if (id === 0x001a && cur) cur.streamName = latin(data);
    else if (id === 0x0031 && cur) cur.offset = u32(data, 0);
    p += size;
  }
  return mods.filter((m) => m.name);
}
const latin = (d: Uint8Array) => new TextDecoder('latin1').decode(d).replace(/\0/g, '');

/** Entry points Office runs by itself (one list, shared with the static check). */
export { AUTO_RUN_NAMES } from '../fileAnalysis';
