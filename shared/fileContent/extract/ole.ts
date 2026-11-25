/**
 * OLE / CFB extraction (doc, xls, ppt, vbaProject.bin, MSI): the directory, VBA source (MS-OVBA, never run), auto-run
 * entry points, embedded objects and packages, suspicious stream names, and readable strings of the document streams.
 */
import { stringRuns } from '../../fileAnalysis';
import { latin1 } from '../decode';
import type { Env } from '../env';
import { parseCfb, type CfbEntry } from '../cfb';
import { AUTO_RUN_NAMES, decompressOvba, parseVbaDir } from '../ovba';
import { LIMITS } from '../limits';
import { safeName, safeSegment } from '../names';

const MAX_STREAM = LIMITS.maxVbaModuleBytes;
const DOC_STREAMS = /^(?:WordDocument|1Table|0Table|Workbook|Book|PowerPoint Document|Current User)$/i;

/** Printable ASCII and UTF-16LE runs of at least `min` characters (the document text of legacy Office lives in these). */
export function printableStrings(b: Uint8Array, min = 6, cap = 200_000): string {
  return stringRuns(b, { min, whitespace: true, maxChars: cap }).join('\n');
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
  const { budget } = env;
  const find = (path: string): CfbEntry | undefined => entries.find((e) => e.kind === 'stream' && e.path.toLowerCase() === path.toLowerCase());
  const streams = entries.filter((e) => e.kind === 'stream');
  env.addFact({ id: 'ole-directory', entry, detail: `${streams.length} stream(s), ${entries.filter((e) => e.kind === 'storage').length} storage(s)` });
  const timeUp = (): boolean => { if (!budget.expired()) return false; env.notOpened(entry, 'time budget spent before every stream was read'); return true; };
  const done = () => { if (cfb.problems.length) env.addFact({ id: 'ole-damaged', entry, detail: cfb.problems.slice(0, 3).join('; ') }); if (cfb.readCapped()) env.notOpened(entry, 'streams share sector chains; reading stopped at the read limit'); };

  /* VBA projects */
  const vbaStorages = entries.filter((e) => e.kind === 'storage' && /(?:^|\/)VBA$/i.test(e.path));
  if (vbaStorages.length > LIMITS.maxVbaProjects) budget.trip('vba-projects', `${vbaStorages.length} VBA projects in one file; only the first ${LIMITS.maxVbaProjects} were read.`);
  for (const st of vbaStorages.slice(0, LIMITS.maxVbaProjects)) {
    if (timeUp()) return done();
    env.addFact({ id: 'vba-present', entry, detail: st.path });
    const dirE = find(`${st.path}/dir`);
    const raw = dirE ? read(dirE) : null;
    const dir = raw ? decompressOvba(raw, 0, 1024 * 1024) : null;
    const mods = dir ? parseVbaDir(dir) : [];
    if (!mods.length) { env.addFact({ id: 'vba-unreadable', entry, detail: `${st.path}: the VBA project directory could not be decoded` }); continue; }
    if (mods.length > LIMITS.maxVbaModules) budget.trip('vba-modules', `A VBA project has ${mods.length} modules; only the first ${LIMITS.maxVbaModules} were read.`);
    for (const m of mods.slice(0, LIMITS.maxVbaModules)) {
      if (timeUp()) return done();
      const se = find(`${st.path}/${m.streamName || m.name}`);
      const data = se ? read(se) : null;
      const src = data ? decompressOvba(data, m.offset, MAX_STREAM) : null;
      const where = `${entry} › VBA/${safeSegment(m.name, 60)}`;
      if (!src) { env.addFact({ id: 'vba-unreadable', entry: where, detail: 'module source could not be decoded (it may be p-code only)' }); continue; }
      if (src.length >= MAX_STREAM) budget.trip('vba-module-bytes', `A macro module was cut at ${Math.round(MAX_STREAM / 1048576)} MB of source.`);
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
  const childCap = (): boolean => {
    if (kids < LIMITS.maxOleChildren) return false;
    budget.trip('ole-children', `More than ${LIMITS.maxOleChildren} embedded objects in one OLE file; the rest were not opened.`);
    return true;
  };
  for (const e of streams) {
    if (timeUp()) return done();
    const n = e.name.replace(/[\u0001-\u0005]/g, '');
    if (/^(?:Ole10Native|Package|EmbeddedPackage)$/i.test(n) || /(?:^|\/)ObjectPool\//i.test(e.path)) {
      env.addFact({ id: 'ole-object', entry: `${entry} › ${safeSegment(e.path, 120)}`, detail: n });
    }
    if (/^Equation Native$/i.test(n)) env.addFact({ id: 'ole-equation', entry: `${entry} › ${safeSegment(e.path, 120)}` });
    // control characters other than the standard \x01-\x05 prefixes are a disguise, and so are a few package names
    // eslint-disable-next-line no-control-regex
    if (/[\u0006-\u001f]/.test(e.name) || /(?:^|\/)(?:Shell|Script|Cmd|Payload|Dropper)/i.test(e.path)) env.addFact({ id: 'ole-suspicious-stream', entry: `${entry} › ${safeSegment(e.path, 120)}` });
    if (e.size === 0 || !/^Ole10Native$/i.test(n)) continue;
    if (e.size > MAX_STREAM * 4) { env.notOpened(`${entry} › ${safeSegment(e.path, 120)}`, 'embedded OLE package larger than the extraction limit'); continue; }
    if (childCap()) continue;
    const data = read(e);
    if (data) {
      const { filename, payload } = ole10Payload(data);
      if (filename) env.addFact({ id: 'ole-package', entry: `${entry} › ${safeSegment(e.path, 120)}`, detail: safeName(filename, 120) });
      if (payload) { kids++; await env.child(`ole10native-${kids}${/\.[a-z0-9]{1,5}$/i.test(filename) ? `.${filename.split('.').pop()}` : '.bin'}`, payload, 'embedded OLE package'); }
    }
  }

  /* readable text of the document streams (and a bounded look at the rest) */
  let left = LIMITS.maxOleTextBytes;
  let skippedBig = 0;
  for (const e of streams) {
    if (e.size === 0 || /VBA\//i.test(e.path)) continue;
    if (left <= 0) { budget.trip('ole-text', `Text was read from the first ${Math.round(LIMITS.maxOleTextBytes / 1048576)} MB of OLE streams only.`); break; }
    if (timeUp()) return done();
    const doc = DOC_STREAMS.test(e.name);
    const big = !doc && e.size > LIMITS.maxOleStringStream;
    const data = read(e);
    if (!data) continue;
    if (!big) left -= data.length;
    if (data[0] === 0x4d && data[1] === 0x5a) {
      env.addFact({ id: 'embedded-pe-in-ole', entry: `${entry} › ${safeSegment(e.path, 120)}` });
      if (!childCap()) { kids++; await env.child(`ole-stream-${kids}.bin`, data, 'executable inside an OLE stream'); }
      continue;
    }
    if (big) { skippedBig++; continue; }
    const s = printableStrings(data.subarray(0, MAX_STREAM));
    if (s) env.addText(`${entry} › ${safeSegment(e.path, 120)}`, doc ? 'text' : 'strings', s);
  }
  if (skippedBig) env.notOpened(entry, `${skippedBig} stream(s) over ${Math.round(LIMITS.maxOleStringStream / 1024)} KB were not read for text`);
  done();
}
