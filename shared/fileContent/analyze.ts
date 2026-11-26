/**
 * Content analysis orchestrator: opens containers (bounded, recursive), runs the extractors, collects URLs, then runs
 * the rule registry. Pure: bytes and a name in, a report out. The clock is injected (`now`) so nothing here reads time.
 * Nothing is executed, rendered, written to disk or sent anywhere.
 */
import { detectType, inspectName } from '../fileAnalysis';
import { sha256Hex } from './hash';
import { detectKind, EXEC_KINDS, MACRO_DOC_EXT, SCRIPT_EXT, type Kind } from './detect';
import { makeEnv, type Env } from './env';
import { extractOle } from './extract/ole';
import { extractOdf, extractOoxml, ooxmlEmbedded, ooxmlWanted, type ZipView } from './extract/ooxml';
import { extractPdf } from './extract/pdf';
import { extractRtf } from './extract/rtf';
import { extractText } from './extract/text';
import { extractGzip, extractLnk, extractOneNote, extractTar, looksLikeTar } from './extract/misc';
import { Budget, LIMITS } from './limits';
import { baseOf, extOf, HAZARD_LABEL, safeName, safeSegment } from './names';
import { runRules } from './rules';
import type { ContentEntry, ContentReport, EmbeddedFile, TextBlock } from './types';
import { collectUrls } from './urls';
import { wordingSource, type WordingSource } from './wording';
import { entryRange, findAppendedZip, readZipDirectory, readZipEntry } from './zip';

export interface AnalyzeOptions {
  /** Monotonic clock in ms (performance.now). Without one there is no soft time limit. */
  now?: () => number;
  maxMs?: number;
  onProgress?: (p: { files: number; entry: string }) => void;
  signal?: AbortSignal;
}

interface NodeInfo { size?: number; compressedSize?: number; flags?: string[]; why?: string; /** Read as a ZIP whatever its first bytes say (an archive appended to another file). */ forceZip?: boolean }
const EXEC_EXT_NESTED = new Set(['exe', 'dll', 'scr', 'com', 'pif', 'sys', 'cpl', 'msi', 'jar']);

/** Payload flags from a name alone, for entries whose bytes were never read (encrypted, unsupported, past a limit). */
function flagsByName(name: string): string[] {
  const ext = extOf(name);
  if (!ext) return [];
  const out: string[] = [];
  if (EXEC_EXT_NESTED.has(ext)) out.push('executable');
  if (SCRIPT_EXT.has(ext) && ext !== 'url') out.push('script');
  if (ext === 'lnk') out.push('shortcut');
  if (ext === 'iso' || ext === 'img') out.push('disk-image');
  if (MACRO_DOC_EXT.has(ext)) out.push('macro-document');
  return out.length ? [...out, 'type from name only'] : out;
}
const ZIP_LIKE = new Set(['zip', 'ooxml', 'odf', 'jar']);
const PACKAGE_EXEC = /\.(?:exe|dll|scr|com|bat|cmd|ps1|vbs|js|hta|wsf|lnk|iso|img|jar|msi)$/i;

export async function analyzeContent(bytes: Uint8Array, name: string, opts: AnalyzeOptions = {}): Promise<ContentReport> {
  return (await analyzeContentWithWording(bytes, name, opts)).report;
}

/**
 * The report, plus the readable text when it is prose in a language other than English (`wording`): the caller sends
 * that text, never the file, for machine translation and applies the result with applyWordingTranslation (./wording.ts).
 * Kept out of the report so the text is never exported or stored with it.
 */
export async function analyzeContentWithWording(bytes: Uint8Array, name: string, opts: AnalyzeOptions = {}): Promise<{ report: ContentReport; wording: WordingSource | null }> {
  const budget = new Budget(opts.now ?? null, opts.maxMs ?? LIMITS.maxParseMs);
  const entries: ContentEntry[] = [];
  const whyOf = new Map<number, string>();
  const idByPath = new Map<string, number>();
  const notOpened: { entry: string; reason: string }[] = [];
  const aborted = () => { if (opts.signal?.aborted) throw new DOMException('Analysis cancelled', 'AbortError'); };

  const markNotOpened = (path: string, reason: string) => {
    if (!notOpened.some((n) => n.entry === path && n.reason === reason)) notOpened.push({ entry: path, reason });
    const id = idByPath.get(path);
    if (id !== undefined) { entries[id].status = 'not-opened'; entries[id].reason = reason; }
  };
  const listNode = (path: string, parent: number, depth: number, info: NodeInfo, status: ContentEntry['status'], reason: string | null): ContentEntry | null => {
    if (entries.length >= LIMITS.maxEntriesTotal) { budget.trip('entries-total', `More than ${LIMITS.maxEntriesTotal} entries in total; the rest were not listed.`); return null; }
    const e: ContentEntry = { id: entries.length, parent, path, depth, size: info.size ?? null, compressedSize: info.compressedSize ?? null, kind: 'unknown', typeLabel: 'Not read', sha256: null, flags: [...(info.flags ?? [])], status, reason };
    entries.push(e);
    idByPath.set(path, e.id);
    return e;
  };

  // eslint-disable-next-line prefer-const
  let env: Env;
  const child = async (cname: string, cbytes: Uint8Array, why: string) => {
    const cur = currentPath[currentPath.length - 1];
    await processFile(cbytes, `${cur.path} › ${safeSegment(cname, 120)}`, cur.id, cur.depth + 1, { why });
  };
  env = makeEnv(budget, child, (path, reason) => { markNotOpened(path, reason); });
  const currentPath: { path: string; id: number; depth: number }[] = [];
  const packageParts = new Set<string>();

  async function processFile(data: Uint8Array, path: string, parent: number | null, depth: number, info: NodeInfo & { rawName?: string }): Promise<number> {
    aborted();
    const node = listNode(path, parent ?? -1, depth, { ...info, size: info.size ?? data.length }, 'listed', null);
    if (!node) return -1;
    if (parent === null || parent < 0) node.parent = null;
    if (info.why) whyOf.set(node.id, info.why);
    opts.onProgress?.({ files: entries.length, entry: path });

    const baseName = baseOf(path.split(' › ').pop() ?? path);
    const kind: Kind = info.forceZip ? { id: 'zip', label: 'ZIP archive (appended)' } : detectKind(data, baseName);
    node.kind = kind.id;
    node.typeLabel = kind.label;
    node.sha256 = await sha256Hex(data);
    const ext = extOf(baseName);
    if (EXEC_KINDS.has(kind.id)) node.flags.push('executable');
    if (kind.id === 'script' || (ext && SCRIPT_EXT.has(ext) && ext !== 'url')) node.flags.push('script');
    if (kind.id === 'lnk' || ext === 'lnk') node.flags.push('shortcut');
    if (kind.id === 'iso' || ext === 'iso' || ext === 'img') node.flags.push('disk-image');
    if (ext && MACRO_DOC_EXT.has(ext)) node.flags.push('macro-document');
    if (['zip', 'rar', '7z', 'gzip', 'tar', 'cab'].includes(kind.id)) node.flags.push('archive');
    // Parts an Office package always stores under fixed names (vbaProject.bin, oleObject1.bin, activeX1.bin): their
    // ".bin" says nothing about the type, and their macros belong to the document, which is flagged on its own.
    const parentKind = parent !== null && parent >= 0 ? entries[parent]?.kind : null;
    const packagePart = (parentKind === 'ooxml' || parentKind === 'odf') && ooxmlEmbedded(path.split(' › ').pop() ?? '');
    if (packagePart) packageParts.add(path);
    if (depth > 0 && !(packagePart && ext === 'bin')) {
      const mism = inspectName(data, baseName, detectType(data)).filter((f) => f.severity !== 'info' && /does not match|Executable code|Double extension|override/i.test(f.title));
      if (mism.length) { node.flags.push('disguised'); env.addFact({ id: 'disguised-entry', entry: path, detail: mism.map((f) => f.title).join('; ').slice(0, 300), data: { severe: mism.some((f) => f.severity === 'high') } }); }
    }
    if (depth > LIMITS.maxDepth) {
      budget.trip('depth', `Containers nested more than ${LIMITS.maxDepth} levels deep were not opened.`);
      node.status = 'not-opened'; node.reason = 'nesting depth limit'; notOpened.push({ entry: path, reason: 'nesting depth limit' });
      // the directory costs nothing to read: payload names below the limit are still reported
      if (kind.id === 'zip') {
        const names = (readZipDirectory(data)?.entries ?? []).map((e) => e.name).filter((n) => flagsByName(n).length);
        if (names.length) env.addFact({ id: 'payload-name-unopened', entry: path, detail: names.slice(0, 5).map((n) => safeName(n, 80)).join(', '), data: { count: names.length } });
      }
      return node.id;
    }
    if (budget.expired()) { node.status = 'not-opened'; node.reason = 'time budget spent'; notOpened.push({ entry: path, reason: 'time budget spent' }); return node.id; }

    currentPath.push({ path, id: node.id, depth });
    try {
      await dispatch(data, path, node, kind, depth, baseName);
      if (!ZIP_LIKE.has(node.kind)) await appendedZip(data, path, node, depth);
    } catch (e) {
      if (e instanceof DOMException && e.name === 'AbortError') throw e;
      node.status = 'not-opened';
      node.reason = 'analysis of this entry failed';
      notOpened.push({ entry: path, reason: `analysis of this entry failed (${e instanceof Error ? e.message.slice(0, 80) : 'error'})` });
    } finally { currentPath.pop(); }
    return node.id;
  }

  async function dispatch(data: Uint8Array, path: string, node: ContentEntry, kind: Kind, depth: number, baseName: string): Promise<void> {
    const open = () => { node.status = 'opened'; };
    switch (kind.id) {
      case 'zip': await processZip(data, path, node, depth); return;
      case 'ole': open(); await extractOle(env, path, data); return;
      case 'rtf': open(); await extractRtf(env, path, data); return;
      case 'pdf': open(); await extractPdf(env, path, data); return;
      case 'html': case 'svg': case 'script': case 'csv': case 'text': open(); await extractText(env, path, data, kind.id, baseName); return;
      case 'lnk': open(); extractLnk(env, path, data); return;
      case 'onenote': open(); await extractOneNote(env, path, data); return;
      case 'gzip': open(); await extractGzip(env, path, data, baseName); return;
      case 'rar': case '7z': case 'cab': markNotOpened(path, `${kind.label} archives are not opened (listed and hashed only)`); return;
      case 'iso': markNotOpened(path, 'disk image contents are not listed'); return;
      default:
        if (looksLikeTar(data)) { node.kind = 'tar'; node.typeLabel = 'TAR archive'; node.flags.push('archive'); open(); await extractTar(env, path, data); }
      // executables, images and unknown binaries are hashed and typed; there is nothing to open
    }
  }

  /** A ZIP archive after the end of another format (polyglot, self-extractor): opened as a child and flagged. */
  async function appendedZip(data: Uint8Array, path: string, node: ContentEntry, depth: number): Promise<void> {
    const z = findAppendedZip(data);
    if (!z) return;
    node.flags.push('appended archive');
    env.addFact({ id: 'polyglot', entry: path, detail: `${node.typeLabel} with a ZIP archive ${z.absolute ? 'built in (self-extractor layout)' : `appended at byte ${z.start}`}` });
    await processFile(z.absolute ? data : data.subarray(z.start), `${path} › appended ZIP`, node.id, depth + 1, { why: 'ZIP archive appended to the file', forceZip: true });
  }

  async function processZip(data: Uint8Array, path: string, node: ContentEntry, depth: number): Promise<void> {
    const dir = readZipDirectory(data);
    if (!dir) { markNotOpened(path, 'ZIP directory not found (truncated or corrupt)'); env.addFact({ id: 'zip-corrupt', entry: path }); return; }
    node.status = 'opened';
    for (const p of dir.problems) env.addFact({ id: 'zip-damaged', entry: path, detail: p });
    if (dir.cut) budget.trip('entries', `${dir.total} entries listed in the directory; only the first ${dir.entries.length} were read.`);
    else if (dir.total > dir.entries.length) notOpened.push({ entry: path, reason: `the ZIP directory is damaged: ${dir.total - dir.entries.length} of ${dir.total} entries could not be read` });
    const files = dir.entries.filter((e) => !/[\\/]$/.test(e.name));
    const lower = new Set(files.map((e) => e.name.replace(/\\/g, '/').toLowerCase()));
    const hasName = (n: string) => lower.has(n.toLowerCase());
    let sub: 'ooxml' | 'odf' | 'jar' | 'zip' = 'zip';
    if (hasName('[Content_Types].xml')) sub = 'ooxml';
    else if (hasName('mimetype') && (hasName('content.xml') || hasName('META-INF/manifest.xml'))) sub = 'odf';
    else if (hasName('META-INF/MANIFEST.MF')) sub = 'jar';
    if (sub !== 'zip') {
      node.kind = sub;
      node.typeLabel = sub === 'ooxml' ? 'Office Open XML document' : sub === 'odf' ? 'OpenDocument file' : 'Java archive (JAR)';
      node.flags = node.flags.filter((f) => f !== 'archive');
    }
    const isPackage = sub !== 'zip';
    if (sub === 'jar') node.flags.push('executable');

    let usizeSum = 0, csizeSum = 0, hazards = 0, overlaps = 0;
    const ranges: [number, number][] = [];
    const cache = new Map<string, Uint8Array | null>();
    const byName = new Map(files.map((e) => [e.name.replace(/\\/g, '/').toLowerCase(), e]));
    const view: ZipView = {
      names: files.map((e) => e.name.replace(/\\/g, '/')),
      async get(n) {
        const key = n.toLowerCase();
        if (cache.has(key)) return cache.get(key)!;
        const e = byName.get(key);
        if (!e) return null;
        const r = await readZipEntry(data, e, budget);
        cache.set(key, r.ok ? r.bytes : null);
        if (!r.ok) markNotOpened(`${path} › ${safeSegment(e.name, 120)}`, r.reason);
        return r.ok ? r.bytes : null;
      },
    };

    for (const e of files) {
      aborted();
      if (budget.expired()) { markNotOpened(path, 'time budget spent before every entry was read'); break; }
      usizeSum += e.usize; csizeSum += e.csize;
      const epath = `${path} › ${safeSegment(e.name, 160)}`;
      const flags: string[] = [];
      for (const h of e.hazards) { flags.push(`name: ${HAZARD_LABEL[h]}`); if (hazards++ < 40) env.addFact({ id: 'name-hazard', entry: path, detail: `${safeName(e.name, 120)}: ${HAZARD_LABEL[h]}`, data: { hazard: h } }); }
      if (e.duplicate) { flags.push('name: duplicate name'); if (hazards++ < 40) env.addFact({ id: 'name-hazard', entry: path, detail: `${safeName(e.name, 120)}: duplicate name`, data: { hazard: 'duplicate' } }); }
      if (e.encrypted) {
        flags.push('encrypted');
        env.addFact({ id: 'encrypted-entry', entry: path, detail: safeName(e.name, 120) });
        const n = listNode(epath, node.id, depth + 1, { size: e.usize, compressedSize: e.csize, flags: [...flags, ...flagsByName(e.name)] }, 'not-opened', 'encrypted entry (password protected)');
        if (n) { n.kind = 'encrypted'; n.typeLabel = 'Encrypted entry'; notOpened.push({ entry: epath, reason: 'encrypted entry (password protected)' }); }
        continue;
      }
      const read = !isPackage || ooxmlEmbedded(e.name) || PACKAGE_EXEC.test(e.name);
      if (!read) {
        const n = listNode(epath, node.id, depth + 1, { size: e.usize, compressedSize: e.csize, flags }, 'listed', null);
        if (n) { const ext = extOf(e.name); n.kind = ext ?? 'file'; n.typeLabel = ooxmlWanted(e.name) ? 'Package part (read for text and relationships)' : 'Package part'; }
        continue;
      }
      // checked before inflating: the entry would not be listed anyway, so its data must not be read either
      if (entries.length >= LIMITS.maxEntriesTotal) { budget.trip('entries-total', `More than ${LIMITS.maxEntriesTotal} entries in total; the rest were not listed.`); break; }
      // entries whose data overlaps another's: one stream read many times is a decompression-bomb technique
      const range = entryRange(data, e);
      if (range && range[1] > range[0] && ranges.some(([a, b]) => range[0] < b && a < range[1])) {
        flags.push('overlapping data');
        if (overlaps++ < 20) env.addFact({ id: 'zip-overlap', entry: path, detail: `${safeName(e.name, 120)} reuses another entry's data` });
        const n = listNode(epath, node.id, depth + 1, { size: e.usize, compressedSize: e.csize, flags: [...flags, ...flagsByName(e.name)] }, 'not-opened', 'its data overlaps another entry (overlapping entries)');
        if (n) notOpened.push({ entry: epath, reason: 'its data overlaps another entry (overlapping entries)' });
        continue;
      }
      if (range) ranges.push(range);
      const r = await readZipEntry(data, e, budget);
      if (!r.ok) {
        const n = listNode(epath, node.id, depth + 1, { size: e.usize, compressedSize: e.csize, flags: [...flags, ...flagsByName(e.name)] }, 'not-opened', r.reason);
        if (n) notOpened.push({ entry: epath, reason: r.reason });
        if (r.bomb) env.addFact({ id: 'zip-bomb', entry: path, detail: `${safeName(e.name, 120)}: ${r.reason}` });
        continue;
      }
      if (r.mismatch) { flags.push('size mismatch'); env.addFact({ id: 'size-mismatch', entry: path, detail: safeName(e.name, 120) }); }
      if (r.lying) env.addFact({ id: 'zip-bomb', entry: path, detail: `${safeName(e.name, 120)}: inflates to ${r.bytes.length} bytes, its header says ${e.usize}` });
      cache.set(e.name.replace(/\\/g, '/').toLowerCase(), r.bytes);
      await processFile(r.bytes, epath, node.id, depth + 1, { size: e.usize, compressedSize: e.csize, flags });
    }
    if (usizeSum > LIMITS.ratioFloorBytes && csizeSum > 0 && usizeSum / csizeSum > LIMITS.maxRatio) env.addFact({ id: 'zip-bomb', entry: path, detail: `declared ratio ${Math.round(usizeSum / csizeSum)}:1` });

    if (sub === 'ooxml') await extractOoxml(env, view, path);
    else if (sub === 'odf' || sub === 'jar') await extractOdf(env, view, path);
  }

  /* run */
  const rootId = await processFile(bytes, safeSegment(name, 200) || 'file', null, 0, {});
  const rootNode = entries[rootId];

  // an Office document with a VBA project is a macro document whatever its extension says
  for (const f of env.facts) if (f.id === 'vba-present' && !packageParts.has(f.entry)) { const id = idByPath.get(f.entry); if (id !== undefined && !entries[id].flags.includes('macro-document')) entries[id].flags.push('macro-document'); }

  const collected = collectUrls(env.urlHits);
  const embedded: EmbeddedFile[] = [];
  for (const e of entries) {
    if (e.depth === 0 || !e.sha256 || e.size === null) continue;
    const why = e.flags.includes('executable') ? 'executable' : e.flags.includes('macro-document') ? 'macro document' : e.flags.includes('script') ? 'script' : e.flags.includes('shortcut') ? 'shortcut' : e.flags.includes('disk-image') ? 'disk image' : e.flags.includes('archive') ? 'archive' : null;
    if (!why || embedded.length >= LIMITS.maxEmbedded) continue;
    embedded.push({ entry: e.path, sha256: e.sha256, typeLabel: e.typeLabel, kind: e.kind, size: e.size, flags: e.flags, why: whyOf.get(e.id) ? `${why} (${whyOf.get(e.id)})` : why });
  }

  const ctx = { name, fileKind: rootNode?.kind ?? 'unknown', entries, facts: env.facts, texts: env.texts, urls: collected.records, embedded, truncated: budget.truncated, notOpened, expired: () => budget.expired() };
  const findings = runRules(ctx).slice(0, LIMITS.maxFindings);

  const report: ContentReport = {
    version: 1, name, size: bytes.length, sha256: rootNode?.sha256 ?? '', kind: rootNode?.kind ?? 'unknown', typeLabel: rootNode?.typeLabel ?? 'Unknown',
    entries, findings, urls: collected.records, urlTotal: collected.total, urlsCut: collected.cut, urlsRejected: collected.rejected, urlsIgnored: collected.ignored,
    embedded, notOpened, truncated: budget.truncated, excerpt: buildExcerpt(env.texts),
    stats: { files: entries.length, urls: collected.total, findings: findings.length, bytesRead: budget.bytes, ms: budget.elapsed() },
    // a partial result: a limit tripped, something was not opened, a rule could not run, or the wording could not be read
    complete: budget.truncated.length === 0 && notOpened.length === 0 && !findings.some((f) => f.partial),
  };
  return { report, wording: report.findings.some((f) => f.rule === 'lure-wording' && f.partial) ? wordingSource(env.texts) : null };
}

const EXCERPT_ORDER: Record<string, number> = { macro: 0, script: 1, formula: 2, field: 3, text: 4, strings: 5, 'html-source': 9 };

function buildExcerpt(texts: TextBlock[]): string {
  const parts: string[] = [];
  let used = 0;
  const sorted = [...texts].filter((t) => t.kind !== 'html-source').sort((a, b) => (EXCERPT_ORDER[a.kind] ?? 6) - (EXCERPT_ORDER[b.kind] ?? 6));
  for (const t of sorted) {
    if (used >= LIMITS.maxExcerpt) break;
    // eslint-disable-next-line no-control-regex
    const body = t.text.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u200b-\u200d\u2028\u2029\u2060\ufeff\u202a-\u202e\u2066-\u2069]/g, '·').slice(0, Math.min(2000, LIMITS.maxExcerpt - used));
    if (!body.trim()) continue;
    const head = `── ${safeName(t.entry, 100)} [${t.kind}] ──\n`;
    parts.push(head + body);
    used += head.length + body.length;
  }
  return parts.join('\n\n');
}
