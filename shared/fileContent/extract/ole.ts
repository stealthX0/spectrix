/**
 * OLE / CFB extraction (doc, xls, ppt, vbaProject.bin, MSI): the directory, VBA source (MS-OVBA, never run), auto-run
 * entry points, embedded objects and packages, suspicious stream names, and readable strings of the document streams.
 */
import { latin1 } from '../decode';
import type { Env } from '../env';
import { parseCfb, type CfbEntry } from '../cfb';
import { AUTO_RUN_NAMES, decompressOvba, parseVbaDir } from '../ovba';
import { safeName } from '../names';

const MAX_STREAM = 4 * 1024 * 1024;
const DOC_STREAMS = /^(?:WordDocument|1Table|0Table|Workbook|Book|PowerPoint Document|Current User)$/i;

/** Printable ASCII and UTF-16LE runs of at least `min` characters (the document text of legacy Office lives in these). */
export function printableStrings(b: Uint8Array, min = 6, cap = 200_000): string {
  const out: string[] = [];
  let total = 0;
  const push = (s: string) => { if (total < cap) { out.push(s); total += s.length + 1; } };
  let cur = '';
  for (let i = 0; i < b.length && total < cap; i++) {
    const c = b[i];
    if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) cur += String.fromCharCode(c);
    else { if (cur.length >= min) push(cur.slice(0, 2000)); cur = ''; }
    if (cur.length > 4000) { push(cur.slice(0, 2000)); cur = ''; }
  }
  if (cur.length >= min) push(cur);
  for (const parity of [0, 1]) {
    let w = '';
    for (let i = parity; i + 1 < b.length && total < cap; i += 2) {
      const lo = b[i], hi = b[i + 1];
      if (hi === 0 && (lo === 9 || lo === 10 || lo === 13 || (lo >= 32 && lo < 127))) w += String.fromCharCode(lo);
      else { if (w.length >= min) push(w.slice(0, 2000)); w = ''; }
      if (w.length > 4000) { push(w.slice(0, 2000)); w = ''; }
    }
    if (w.length >= min) push(w);
  }
  return out.join('\n');
}

const cstr = (b: Uint8Array, o: number): { s: string; next: number } => {
  let e = o;
  while (e < b.length && b[e] !== 0 && e - o < 300) e++;
  return { s: latin1(b.subarray(o, e)), next: e + 1 };
};

/** Where the payload of an \x01Ole10Native stream starts: the first well-known magic after the header strings. */
function ole10Payload(b: Uint8Array): { filename: string; payload: Uint8Array | null } {
  if (b.length < 12) return { filename: '', payload: null };
  let p = 6; // size(4) + type(2)
  const label = cstr(b, p); p = label.next;
  const file = cstr(b, p); p = file.next;
  const limit = Math.min(b.length - 2, p + 600);
  for (let i = p; i < limit; i++) {
    const mz = b[i] === 0x4d && b[i + 1] === 0x5a;
    const ole = b[i] === 0xd0 && b[i + 1] === 0xcf;
    const zip = b[i] === 0x50 && b[i + 1] === 0x4b;
    if (mz || ole || zip) return { filename: file.s || label.s, payload: b.subarray(i) };
  }
  return { filename: file.s || label.s, payload: null };
}

export async function extractOle(env: Env, entry: string, bytes: Uint8Array): Promise<void> {
  const cfb = parseCfb(bytes);
  if ('error' in cfb) { env.notOpened(entry, `OLE file could not be read (${cfb.error})`); return; }
  const { entries, read } = cfb;
  const find = (path: string): CfbEntry | undefined => entries.find((e) => e.kind === 'stream' && e.path.toLowerCase() === path.toLowerCase());
  const streams = entries.filter((e) => e.kind === 'stream');
  env.addFact({ id: 'ole-directory', entry, detail: `${streams.length} stream(s), ${entries.filter((e) => e.kind === 'storage').length} storage(s)` });
  if (cfb.problems.length) env.addFact({ id: 'ole-damaged', entry, detail: cfb.problems.slice(0, 3).join('; ') });

  /* VBA projects */
  const vbaStorages = entries.filter((e) => e.kind === 'storage' && /(?:^|\/)VBA$/i.test(e.path));
  for (const st of vbaStorages.slice(0, 4)) {
    env.addFact({ id: 'vba-present', entry, detail: st.path });
    const dirE = find(`${st.path}/dir`);
    const raw = dirE ? read(dirE) : null;
    const dir = raw ? decompressOvba(raw, 0, 1024 * 1024) : null;
    const mods = dir ? parseVbaDir(dir) : [];
    if (!mods.length) { env.addFact({ id: 'vba-unreadable', entry, detail: `${st.path}: the VBA project directory could not be decoded` }); continue; }
    for (const m of mods.slice(0, 80)) {
      const se = find(`${st.path}/${m.streamName || m.name}`);
      const data = se ? read(se) : null;
      const src = data ? decompressOvba(data, m.offset, MAX_STREAM) : null;
      const where = `${entry} › VBA/${safeName(m.name, 60)}`;
      if (!src) { env.addFact({ id: 'vba-unreadable', entry: where, detail: 'module source could not be decoded (it may be p-code only)' }); continue; }
      const code = latin1(src);
      env.addFact({ id: 'vba-module', entry: where, detail: m.name });
      env.addText(where, 'macro', code);
      const auto = AUTO_RUN_NAMES.exec(code);
      if (auto) env.addFact({ id: 'macro-autorun', entry: where, detail: auto[0] });
    }
  }
  if (!vbaStorages.length && entries.some((e) => /^_VBA_PROJECT$/i.test(e.name))) env.addFact({ id: 'vba-present', entry, detail: '_VBA_PROJECT' });

  /* embedded objects and packages */
  let kids = 0;
  for (const e of streams) {
    const n = e.name.replace(/[\u0001-\u0005]/g, '');
    if (/^(?:Ole10Native|Package|EmbeddedPackage)$/i.test(n) || /(?:^|\/)ObjectPool\//i.test(e.path)) {
      env.addFact({ id: 'ole-object', entry: `${entry} › ${safeName(e.path, 120)}`, detail: n });
    }
    if (/^Equation Native$/i.test(n)) env.addFact({ id: 'ole-equation', entry: `${entry} › ${safeName(e.path, 120)}` });
    // control characters other than the standard \x01-\x05 prefixes are a disguise, and so are a few package names
    // eslint-disable-next-line no-control-regex
    if (/[\u0006-\u001f]/.test(e.name) || /(?:^|\/)(?:Shell|Script|Cmd|Payload|Dropper)/i.test(e.path)) env.addFact({ id: 'ole-suspicious-stream', entry: `${entry} › ${safeName(e.path, 120)}` });
    if (kids >= 10 || e.size === 0 || e.size > MAX_STREAM * 4) continue;
    if (/^Ole10Native$/i.test(n)) {
      const data = read(e);
      if (data) {
        const { filename, payload } = ole10Payload(data);
        if (filename) env.addFact({ id: 'ole-package', entry: `${entry} › ${safeName(e.path, 120)}`, detail: safeName(filename, 120) });
        if (payload) { kids++; await env.child(`ole10native-${kids}${/\.[a-z0-9]{1,5}$/i.test(filename) ? `.${filename.split('.').pop()}` : '.bin'}`, payload, 'embedded OLE package'); }
      }
    }
  }

  /* readable text of the document streams (and a bounded look at the rest) */
  let budget = 8 * 1024 * 1024;
  for (const e of streams) {
    if (budget <= 0 || e.size === 0) continue;
    if (/VBA\//i.test(e.path)) continue;
    const doc = DOC_STREAMS.test(e.name);
    if (!doc && e.size > 512 * 1024) continue;
    const data = read(e);
    if (!data) continue;
    budget -= data.length;
    if (data[0] === 0x4d && data[1] === 0x5a && kids < 10) { kids++; env.addFact({ id: 'embedded-pe-in-ole', entry: `${entry} › ${safeName(e.path, 120)}` }); await env.child(`ole-stream-${kids}.bin`, data, 'executable inside an OLE stream'); continue; }
    const s = printableStrings(data.subarray(0, MAX_STREAM));
    if (s) env.addText(`${entry} › ${safeName(e.path, 120)}`, doc ? 'text' : 'strings', s);
  }
}
