/**
 * Fixtures for content-analysis tests, built in code: a tiny zip writer, an OLE/CFB writer, MS-OVBA (literal-only)
 * compression, and small hand-made OOXML / RTF / PDF / HTML samples. They contain only benign marker strings that
 * trigger the rules; there is no real malware here.
 */
import { deflateRawSync, deflateSync, gzipSync } from 'node:zlib';
import { analyzeContent } from '../shared/fileContent/analyze';
import type { ContentReport } from '../shared/fileContent/types';

export const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const u16 = (n: number) => [n & 255, (n >> 8) & 255];
const u32 = (n: number) => [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255];

const CRC = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
export const crc32 = (b: Uint8Array): number => { let c = 0xffffffff; for (const x of b) c = CRC[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };

export interface ZipIn { name: string; data?: Uint8Array | string; store?: boolean; encrypted?: boolean; claimUsize?: number; rawData?: Uint8Array }

/** A minimal zip writer. `claimUsize` lies about the uncompressed size; `rawData` supplies pre-compressed bytes. */
export function zip(entries: ZipIn[], opts: { utf8?: boolean } = {}): Uint8Array {
  const parts: number[][] = [];
  const central: number[][] = [];
  let off = 0;
  for (const e of entries) {
    const raw = typeof e.data === 'string' ? enc(e.data) : e.data ?? new Uint8Array();
    const method = e.store ? 0 : 8;
    const comp = e.rawData ?? (e.store ? raw : deflateRawSync(raw));
    const name = Array.from(enc(e.name));
    const flags = (e.encrypted ? 1 : 0) | (opts.utf8 === false ? 0 : 0x800);
    const usize = e.claimUsize ?? raw.length;
    const local = [...u32(0x04034b50), ...u16(20), ...u16(flags), ...u16(method), ...u16(0), ...u16(0), ...u32(crc32(raw)), ...u32(comp.length), ...u32(usize), ...u16(name.length), ...u16(0), ...name];
    parts.push(local, Array.from(comp));
    central.push([...u32(0x02014b50), ...u16(20), ...u16(20), ...u16(flags), ...u16(method), ...u16(0), ...u16(0), ...u32(crc32(raw)), ...u32(comp.length), ...u32(usize), ...u16(name.length), ...u16(0), ...u16(0), ...u16(0), ...u16(0), ...u32(0), ...u32(off), ...name]);
    off += local.length + comp.length;
  }
  const cd = central.flat();
  const end = [...u32(0x06054b50), ...u16(0), ...u16(0), ...u16(entries.length), ...u16(entries.length), ...u32(cd.length), ...u32(off), ...u16(0)];
  return Uint8Array.from([...parts.flat(), ...cd, ...end]);
}

/* ---------------------------------------------------------------- OOXML */

const CT = '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>';
export const rels = (items: { type: string; target: string; external?: boolean }[]): string =>
  `<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${items.map((r, i) => `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/${r.type}" Target="${r.target}"${r.external ? ' TargetMode="External"' : ''}/>`).join('')}</Relationships>`;
const W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"';

export function docx(o: { paragraphs?: string[]; fields?: string[]; rels?: Parameters<typeof rels>[0]; extra?: ZipIn[]; altChunk?: boolean } = {}): Uint8Array {
  const body = (o.paragraphs ?? ['Hello world']).map((p) => `<w:p><w:r><w:t>${p}</w:t></w:r></w:p>`).join('')
    + (o.fields ?? []).map((f) => `<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> ${f} </w:instrText></w:r></w:p>`).join('')
    + (o.altChunk ? '<w:altChunk r:id="rId9"/>' : '');
  return zip([
    { name: '[Content_Types].xml', data: CT },
    { name: 'word/document.xml', data: `<?xml version="1.0"?><w:document ${W}><w:body>${body}</w:body></w:document>` },
    ...(o.rels ? [{ name: 'word/_rels/document.xml.rels', data: rels(o.rels) }] : []),
    ...(o.extra ?? []),
  ]);
}

export function xlsx(o: { sheets?: { name: string; state?: string }[]; strings?: string[]; formulas?: string[]; macrosheet?: string[]; definedNames?: { name: string; value: string }[]; extra?: ZipIn[] } = {}): Uint8Array {
  const sheets = o.sheets ?? [{ name: 'Sheet1' }];
  return zip([
    { name: '[Content_Types].xml', data: CT },
    { name: 'xl/workbook.xml', data: `<?xml version="1.0"?><workbook><sheets>${sheets.map((s, i) => `<sheet name="${s.name}" sheetId="${i + 1}"${s.state ? ` state="${s.state}"` : ''} r:id="rId${i + 1}"/>`).join('')}</sheets>${o.definedNames ? `<definedNames>${o.definedNames.map((d) => `<definedName name="${d.name}">${d.value}</definedName>`).join('')}</definedNames>` : ''}</workbook>` },
    { name: 'xl/sharedStrings.xml', data: `<sst>${(o.strings ?? ['Total']).map((s) => `<si><t>${s}</t></si>`).join('')}</sst>` },
    { name: 'xl/worksheets/sheet1.xml', data: `<worksheet><sheetData>${(o.formulas ?? ['SUM(A1:A3)']).map((f, i) => `<row r="${i + 1}"><c r="A${i + 1}"><f>${f}</f><v>1</v></c></row>`).join('')}</sheetData></worksheet>` },
    ...(o.macrosheet ? [{ name: 'xl/macrosheets/sheet1.xml', data: `<worksheet><sheetData>${o.macrosheet.map((f, i) => `<row r="${i + 1}"><c r="A${i + 1}"><f>${f}</f></c></row>`).join('')}</sheetData></worksheet>` }] : []),
    ...(o.extra ?? []),
  ]);
}

export function pptx(texts: string[]): Uint8Array {
  return zip([{ name: '[Content_Types].xml', data: CT }, ...texts.map((t, i) => ({ name: `ppt/slides/slide${i + 1}.xml`, data: `<p:sld xmlns:a="x"><a:p><a:r><a:t>${t}</a:t></a:r></a:p></p:sld>` }))]);
}

/* ---------------------------------------------------------------- OLE / CFB */

const ENDOFCHAIN = 0xfffffffe, FATSECT = 0xfffffffd, NOSTREAM = 0xffffffff;

export interface CfbStream { path: string; data: Uint8Array }

/** A CFB (v3, 512-byte sectors) writer with mini-stream support. Directory siblings are chained to the right. */
export function cfb(streams: CfbStream[]): Uint8Array {
  interface Node { name: string; type: 1 | 2 | 5; child: number; right: number; data?: Uint8Array; start: number; size: number }
  const nodes: Node[] = [{ name: 'Root Entry', type: 5, child: NOSTREAM, right: NOSTREAM, start: ENDOFCHAIN, size: 0 }];
  const storageIdx = new Map<string, number>([['', 0]]);
  const lastChild = new Map<number, number>();
  const link = (parent: number, idx: number) => {
    const prev = lastChild.get(parent);
    if (prev === undefined) nodes[parent].child = idx; else nodes[prev].right = idx;
    lastChild.set(parent, idx);
  };
  for (const s of streams) {
    const segs = s.path.split('/');
    let cur = '';
    for (let i = 0; i < segs.length - 1; i++) {
      const next = cur ? `${cur}/${segs[i]}` : segs[i];
      if (!storageIdx.has(next)) { nodes.push({ name: segs[i], type: 1, child: NOSTREAM, right: NOSTREAM, start: 0, size: 0 }); storageIdx.set(next, nodes.length - 1); link(storageIdx.get(cur)!, nodes.length - 1); }
      cur = next;
    }
    nodes.push({ name: segs[segs.length - 1], type: 2, child: NOSTREAM, right: NOSTREAM, data: s.data, start: 0, size: s.data.length });
    link(storageIdx.get(cur)!, nodes.length - 1);
  }
  // mini stream
  const mini: number[] = [];
  const miniFat: number[] = [];
  const bigs: Node[] = [];
  for (const n of nodes) {
    if (n.type !== 2 || !n.data) continue;
    if (n.data.length < 4096) {
      const count = Math.max(1, Math.ceil(n.data.length / 64));
      n.start = miniFat.length;
      for (let i = 0; i < count; i++) miniFat.push(i === count - 1 ? ENDOFCHAIN : miniFat.length + 1);
      const padded = new Uint8Array(count * 64); padded.set(n.data);
      mini.push(...padded);
    } else bigs.push(n);
  }
  const sec = (n: number) => Math.ceil(n / 512);
  const dirSectors = sec(nodes.length * 128);
  const miniFatSectors = sec(miniFat.length * 4);
  const miniSectors = sec(mini.length);
  const bigSectors = bigs.map((b) => sec(b.data!.length));
  const body = dirSectors + miniFatSectors + miniSectors + bigSectors.reduce((a, b) => a + b, 0);
  let fatSectors = 1;
  while (fatSectors * 128 < body + fatSectors) fatSectors++;
  const total = fatSectors + body;
  const fat = new Array<number>(fatSectors * 128).fill(0xffffffff);
  let next = 0;
  const alloc = (count: number): number => {
    const start = next;
    for (let i = 0; i < count; i++) fat[next + i] = i === count - 1 ? ENDOFCHAIN : next + i + 1;
    next += count;
    return start;
  };
  const fatStart = next; for (let i = 0; i < fatSectors; i++) fat[next++] = FATSECT;
  const dirStart = alloc(dirSectors);
  const mfStart = miniFatSectors ? alloc(miniFatSectors) : ENDOFCHAIN;
  const miniStart = miniSectors ? alloc(miniSectors) : ENDOFCHAIN;
  nodes[0].start = miniStart; nodes[0].size = mini.length;
  bigs.forEach((b, i) => { b.start = alloc(bigSectors[i]); });

  const out = new Uint8Array(512 + total * 512);
  out.set([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1], 0);
  out.set([...u16(0x3e), ...u16(3), ...u16(0xfffe), ...u16(9), ...u16(6)], 0x18);
  out.set(u32(fatSectors), 0x2c); out.set(u32(dirStart), 0x30); out.set(u32(4096), 0x38);
  out.set(u32(mfStart), 0x3c); out.set(u32(miniFatSectors), 0x40); out.set(u32(ENDOFCHAIN), 0x44); out.set(u32(0), 0x48);
  for (let i = 0; i < 109; i++) out.set(u32(i < fatSectors ? fatStart + i : 0xffffffff), 0x4c + i * 4);
  const put = (sector: number, data: Uint8Array | number[]) => out.set(data, 512 + sector * 512);
  put(fatStart, Uint8Array.from(fat.flatMap(u32)));
  const dir: number[] = [];
  for (const n of nodes) {
    const e = new Array<number>(128).fill(0);
    const nm = n.name.slice(0, 31);
    for (let i = 0; i < nm.length; i++) { e[i * 2] = nm.charCodeAt(i) & 255; e[i * 2 + 1] = nm.charCodeAt(i) >> 8; }
    e.splice(0x40, 2, ...u16((nm.length + 1) * 2));
    e[0x42] = n.type; e[0x43] = 1;
    e.splice(0x44, 4, ...u32(NOSTREAM)); e.splice(0x48, 4, ...u32(n.right)); e.splice(0x4c, 4, ...u32(n.child));
    e.splice(0x74, 4, ...u32(n.type === 1 ? 0 : n.start)); e.splice(0x78, 4, ...u32(n.size));
    dir.push(...e);
  }
  put(dirStart, dir);
  if (miniFatSectors) put(mfStart, Uint8Array.from(miniFat.flatMap(u32)));
  if (miniSectors) put(miniStart, mini);
  for (const b of bigs) put(b.start, b.data!);
  return out;
}

/** MS-OVBA container with literal-only tokens (valid, if uncompressed). */
export function ovbaCompress(data: Uint8Array): Uint8Array {
  const out: number[] = [1];
  for (let p = 0; p < data.length || p === 0; p += 3600) {
    const chunk = data.subarray(p, p + 3600);
    const body: number[] = [];
    for (let i = 0; i < chunk.length; i += 8) { body.push(0, ...chunk.subarray(i, i + 8)); }
    out.push(...u16(0xb000 | (body.length + 2 - 3)), ...body);
    if (data.length === 0) break;
  }
  return Uint8Array.from(out);
}

/** MS-OVBA compressor with copy tokens (greedy longest match), written from the spec's packing rules, to exercise the decompressor's token math. */
export function ovbaCompressLz(data: Uint8Array): Uint8Array {
  const out: number[] = [1];
  for (let base = 0; base < data.length || base === 0; base += 4096) {
    const chunk = data.subarray(base, base + 4096);
    const body: number[] = [];
    let i = 0;
    while (i < chunk.length) {
      const flagAt = body.length;
      body.push(0);
      let flags = 0;
      for (let bit = 0; bit < 8 && i < chunk.length; bit++) {
        const diff = i;
        const bitCount = Math.max(Math.ceil(Math.log2(Math.max(diff, 1))), 4);
        const maxLen = (0xffff >> bitCount) + 3;
        let bestLen = 0, bestOff = 0;
        for (let off = 1; off <= diff; off++) {
          let l = 0;
          while (i + l < chunk.length && l < maxLen && chunk[i + l] === chunk[i + l - off]) l++;
          if (l > bestLen) { bestLen = l; bestOff = off; }
        }
        if (bestLen >= 3) {
          flags |= 1 << bit;
          const token = ((bestOff - 1) << (16 - bitCount)) | (bestLen - 3);
          body.push(token & 255, token >> 8);
          i += bestLen;
        } else { body.push(chunk[i]); i++; }
      }
      body[flagAt] = flags;
    }
    out.push(...u16(0xb000 | (body.length + 2 - 3)), ...body);
    if (data.length === 0) break;
  }
  return Uint8Array.from(out);
}

const rec = (id: number, data: number[]) => [...u16(id), ...u32(data.length), ...data];
const ascii = (s: string) => Array.from(enc(s));

/** A vbaProject.bin-style CFB: VBA/dir, one stream per module (source at offset 0), VBA/_VBA_PROJECT. */
export function vbaProject(modules: { name: string; code: string }[], prefix = ''): CfbStream[] {
  const dir: number[] = [...rec(0x0001, u32(1)), ...u16(0x0009), ...u32(4), ...u32(0x40a), ...u16(0x1234), ...rec(0x000f, u16(modules.length)), ...rec(0x0013, u16(0xffff))];
  for (const m of modules) dir.push(...rec(0x0019, ascii(m.name)), ...rec(0x001a, ascii(m.name)), ...rec(0x0031, u32(0)), ...rec(0x002b, []));
  dir.push(...rec(0x0010, []));
  const p = prefix ? `${prefix}/` : '';
  return [
    { path: `${p}VBA/dir`, data: ovbaCompress(Uint8Array.from(dir)) },
    { path: `${p}VBA/_VBA_PROJECT`, data: Uint8Array.from([0xcc, 0x61, 0xff, 0xff, 0, 0, 0]) },
    ...modules.map((m) => ({ path: `${p}VBA/${m.name}`, data: ovbaCompress(enc(m.code)) })),
  ];
}

/** A legacy .doc-shaped CFB: WordDocument text plus a Macros storage when modules are given. */
export function doc(text: string, modules?: { name: string; code: string }[]): Uint8Array {
  return cfb([{ path: 'WordDocument', data: enc(text.padEnd(64, ' ')) }, ...(modules ? vbaProject(modules, 'Macros') : [])]);
}

/* ---------------------------------------------------------------- RTF / PDF / HTML */

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export function rtf(o: { text?: string; objdata?: Uint8Array; template?: string; field?: string; objclass?: string } = {}): Uint8Array {
  return enc(`{\\rtf1\\ansi ${o.template ? `{\\*\\template ${o.template}}` : ''}${o.objclass ? `{\\object\\objemb{\\*\\objclass ${o.objclass}}` : ''}${o.objdata ? `{\\*\\objdata ${hex(o.objdata)}}}` : o.objclass ? '}' : ''}${o.field ? `{\\field{\\*\\fldinst ${o.field}}}` : ''}${o.text ?? 'Plain text'}\\par}`);
}
/** An OLE1 object header around `native`, as an RTF \objdata blob holds it. */
export function ole1(className: string, native: Uint8Array): Uint8Array {
  const cn = [...ascii(className), 0];
  return Uint8Array.from([...u32(0x501), ...u32(2), ...u32(cn.length), ...cn, ...u32(1), 0, ...u32(1), 0, ...u32(native.length), ...native]);
}

export function pdf(o: { text?: string[]; uris?: string[]; js?: string; submit?: string; fields?: string[]; embedded?: Uint8Array } = {}): Uint8Array {
  const parts: (string | Uint8Array)[] = ['%PDF-1.4\n'];
  let n = 1;
  if (o.uris?.length) o.uris.forEach((u) => parts.push(`${n++} 0 obj\n<< /Type /Annot /Subtype /Link /A << /S /URI /URI (${u}) >> >>\nendobj\n`));
  if (o.js) parts.push(`${n++} 0 obj\n<< /S /JavaScript /JS (${o.js}) >>\nendobj\n`);
  if (o.submit) parts.push(`${n++} 0 obj\n<< /S /SubmitForm /F (${o.submit}) >>\nendobj\n`);
  if (o.fields) parts.push(`${n++} 0 obj\n<< /AcroForm << /Fields [ ${o.fields.map((f) => `<< /T (${f}) /FT /Tx >>`).join(' ')} ] >> >>\nendobj\n`);
  if (o.text) {
    const content = enc(`BT /F1 12 Tf ${o.text.map((t, i) => `1 0 0 1 72 ${700 - i * 14} Tm (${t.replace(/[()\\]/g, '\\$&')}) Tj`).join(' ')} ET`);
    const z = deflateSync(content);
    parts.push(`${n++} 0 obj\n<< /Length ${z.length} /Filter /FlateDecode >>\nstream\n`, z, '\nendstream\nendobj\n');
  }
  if (o.embedded) {
    const z = deflateSync(o.embedded);
    parts.push(`${n++} 0 obj\n<< /Type /EmbeddedFile /Length ${z.length} /Filter /FlateDecode >>\nstream\n`, z, '\nendstream\nendobj\n');
  }
  parts.push('trailer\n<< /Root 1 0 R >>\n%%EOF\n');
  const total = parts.reduce((a, p) => a + (typeof p === 'string' ? p.length : p.length), 0);
  const out = new Uint8Array(total);
  let o2 = 0;
  for (const p of parts) { const b = typeof p === 'string' ? Uint8Array.from(p, (c) => c.charCodeAt(0)) : p; out.set(b, o2); o2 += b.length; }
  return out;
}

export const PE_STUB = Uint8Array.from([0x4d, 0x5a, 0x90, 0, 3, 0, 0, 0, 4, 0, 0, 0, 0xff, 0xff, ...new Array(48).fill(0), 0x80, 0, 0, 0, ...new Array(64).fill(0), 0x50, 0x45, 0, 0]);
export { gzipSync };

/** Runs the analysis with a real clock (as the browser Worker does). */
export const run = (bytes: Uint8Array | string, name: string, opts: Parameters<typeof analyzeContent>[2] = {}): Promise<ContentReport> =>
  analyzeContent(typeof bytes === 'string' ? enc(bytes) : bytes, name, { now: () => performance.now(), ...opts });
export const titles = (r: ContentReport): string[] => r.findings.map((f) => f.title);
export const hasTitle = (r: ContentReport, re: RegExp): boolean => r.findings.some((f) => re.test(f.title));
export const findingBy = (r: ContentReport, re: RegExp) => r.findings.find((f) => re.test(f.title));
