/**
 * OOXML (docx / xlsx / pptx and macro variants) and ODF extraction. The package is read part by part; relationship
 * targets, field instructions, hidden sheets, macro sheets and defined names become facts and text for the rules.
 */
import { decodeText } from '../decode';
import type { Env } from '../env';
import { LIMITS } from '../limits';
import { safeSegment } from '../names';
import { eachElement, withoutElements, xmlText } from './xml';
import { eachTagSafe } from './tags';

export interface ZipView {
  names: string[];
  get(name: string): Promise<Uint8Array | null>;
}

const lastSeg = (s: string) => s.split('/').pop() ?? s;
const WORD_TEXT = /^word\/(?:glossary\/)?(?:document|header\d*|footer\d*|comments|footnotes|endnotes)\.xml$/i;
/** Document properties and custom XML parts: macros read payloads and settings from here. */
const PROPERTY_PART = /^(?:docProps\/[^/]+|customXml\/item\d*)\.xml$/i;
const SHEET = /^xl\/worksheets\/[^/]+\.xml$/i;
const MACROSHEET = /^xl\/macrosheets\/[^/]+\.xml$/i;
const SLIDE = /^ppt\/(?:slides\/slide\d+|notesSlides\/notesSlide\d+|slideMasters\/slideMaster\d+)\.xml$/i;

/** Which package parts the OOXML extractor reads. Everything else is only listed, never inflated. */
export const ooxmlWanted = (n: string): boolean =>
  /\.rels$/i.test(n) || WORD_TEXT.test(n) || PROPERTY_PART.test(n) || SHEET.test(n) || MACROSHEET.test(n) || SLIDE.test(n) || /^xl\/(?:workbook|sharedStrings)\.xml$/i.test(n);

/**
 * Field instructions of a Word part in document order. A complex field's instruction can be split over many runs
 * (<w:instrText>DD</w:instrText><w:instrText>EAUTO …</w:instrText>), so the runs between its begin and separate/end
 * markers are joined with nothing in between, as Word itself reads them. Nested fields are kept apart. Linear.
 */
export function wordFields(xml: string, cap = 4000): string[] {
  const out: string[] = [];
  const stack: { text: string; open: boolean }[] = [];
  const re = /<w:(fldChar|instrText|fldSimple)\b/g;
  let n = 0;
  for (let m = re.exec(xml); m && n < cap; m = re.exec(xml)) {
    n++;
    const gt = xml.indexOf('>', m.index);
    if (gt < 0) break;
    const tag = xml.slice(m.index, Math.min(gt, m.index + 4000));
    if (m[1] === 'fldChar') {
      const type = /w:fldCharType\s*=\s*["']([a-z]+)/i.exec(tag)?.[1].toLowerCase();
      if (type === 'begin') stack.push({ text: '', open: true });
      else if (type === 'separate') { const top = stack[stack.length - 1]; if (top) top.open = false; }
      else if (type === 'end') { const top = stack.pop(); if (top?.text.trim()) out.push(top.text.trim()); }
    } else if (m[1] === 'fldSimple') {
      const instr = /w:instr\s*=\s*"([^"]{0,4000})"|w:instr\s*=\s*'([^']{0,4000})'/.exec(tag);
      const v = instr?.[1] ?? instr?.[2];
      if (v) out.push(xmlText(v, []));
    } else {
      if (tag.endsWith('/')) continue;
      const end = xml.indexOf('</w:instrText>', gt);
      const inner = xml.slice(gt + 1, end < 0 ? Math.min(xml.length, gt + 4001) : end);
      const t = xmlText(inner, []);
      const top = stack[stack.length - 1];
      if (top) { if (top.open) top.text += t; } // after "separate" comes the field's displayed result, not code
      else if (t) out.push(t); // an instruction outside begin/end markers stands alone
      if (end >= 0) re.lastIndex = end;
    }
  }
  for (const f of stack) if (f.text.trim()) out.push(f.text.trim()); // fields never closed
  return out;
}

/** Parts that are files in their own right: macro projects, embedded objects, ActiveX binaries, packages. */
export const ooxmlEmbedded = (n: string): boolean => /(?:^|\/)(?:vbaProject\.bin|embeddings\/[^/]+|activeX\/[^/]+\.bin|oleObject\d*\.bin)$/i.test(n);

export async function extractOoxml(env: Env, zip: ZipView, entry: string): Promise<void> {
  const names = zip.names;
  const has = (re: RegExp) => names.find((n) => re.test(n));
  const load = async (n: string): Promise<string | null> => {
    const b = await zip.get(n);
    return b ? decodeText(b, 2_000_000).text : null;
  };

  if (names.some((n) => /(?:^|\/)activeX\//i.test(n))) env.addFact({ id: 'activex', entry });
  if (has(/(?:^|\/)vbaProject\.bin$/i)) env.addFact({ id: 'vba-present', entry, detail: 'vbaProject.bin' });
  const xlm = names.filter((n) => MACROSHEET.test(n));
  if (xlm.length) env.addFact({ id: 'xlm-macrosheet', entry, detail: xlm.slice(0, 5).join(', ') });

  /* relationships: every external target */
  const capped = (list: string[], max: number, what: string): string[] => {
    if (list.length > max) env.budget.trip(`ooxml-${what.replace(/\W+/g, '-')}`, `${list.length} ${what} in the package; only the first ${max} were read.`);
    return list.slice(0, max);
  };
  for (const n of capped(names.filter((x) => /\.rels$/i.test(x)), LIMITS.maxRelsParts, 'relationship parts')) {
    if (env.budget.expired()) return;
    const xml = await load(n);
    if (!xml) continue;
    const where = `${entry} › ${safeSegment(n, 160)}`;
    eachTagSafe(xml, ['Relationship'], 4000, (_t, attrs) => {
      const type = lastSeg(attrs.type ?? '').toLowerCase();
      const target = (attrs.target ?? '').trim();
      if ((attrs.targetmode ?? '').toLowerCase() !== 'external' || !target) return;
      if (/^https?:\/\//i.test(target)) {
        const kind = type === 'attachedtemplate' ? 'template' : type === 'hyperlink' ? 'hyperlink' : 'relationship';
        env.addUrl({ raw: target, kind, entry: where });
        env.addFact({ id: type === 'attachedtemplate' ? 'remote-template' : 'external-rel', entry: where, detail: `${type} → ${target.slice(0, 300)}`, data: { type, target: target.slice(0, 600) } });
      } else if (/^(?:file:|\\\\|\/\/)/i.test(target)) {
        env.addFact({ id: 'unc-target', entry: where, detail: `${type} → ${target.slice(0, 300)}`, data: { type, target: target.slice(0, 600) } });
      }
    });
  }

  /* Word */
  for (const n of capped(names.filter((x) => WORD_TEXT.test(x)), LIMITS.maxWordParts, 'Word parts')) {
    if (env.budget.expired()) return;
    const xml = await load(n);
    if (!xml) continue;
    const where = `${entry} › ${safeSegment(n, 160)}`;
    const fields = wordFields(xml);
    if (fields.length) env.addText(where, 'field', fields.join('\n'));
    if (/<w:altChunk\b/.test(xml.slice(0, 2_000_000))) env.addFact({ id: 'altchunk', entry: where });
    env.addText(where, 'text', xmlText(withoutElements(xml, 'w:instrText'), ['w:p']));
  }

  /* document properties and custom XML (macros read payloads from them) */
  for (const n of capped(names.filter((x) => PROPERTY_PART.test(x)), LIMITS.maxPropertyParts, 'property parts')) {
    if (env.budget.expired()) return;
    const xml = await load(n);
    if (xml) env.addText(`${entry} › ${safeSegment(n, 160)}`, 'text', xmlText(xml.replace(/></g, '>\n<'), []));
  }

  /* Excel */
  const wb = names.find((n) => /^xl\/workbook\.xml$/i.test(n));
  if (wb) {
    const xml = await load(wb);
    if (xml) {
      const where = `${entry} › ${safeSegment(wb, 160)}`;
      eachTagSafe(xml, ['sheet'], 500, (_t, a) => {
        const st = (a.state ?? '').toLowerCase();
        if (st === 'veryhidden') env.addFact({ id: 'very-hidden-sheet', entry: where, detail: a.name ?? '' });
        else if (st === 'hidden') env.addFact({ id: 'hidden-sheet', entry: where, detail: a.name ?? '' });
      });
      const defined: string[] = [];
      eachElement(xml, 'definedName', 1000, (inner, a) => {
        const name = a.name ?? '';
        const value = xmlText(inner, []);
        defined.push(`${name} = ${value}`);
        if (/(?:^|\.)(?:Auto_Open|Auto_Close|Auto_Activate)$/i.test(name)) env.addFact({ id: 'auto-open-name', entry: where, detail: `${name} = ${value.slice(0, 200)}` });
      });
      if (defined.length) { env.addFact({ id: 'defined-names', entry: where, detail: defined.slice(0, 20).join('; ').slice(0, 600) }); env.addText(where, 'formula', defined.join('\n')); }
    }
  }
  const ss = names.find((n) => /^xl\/sharedStrings\.xml$/i.test(n));
  if (ss) {
    const xml = await load(ss);
    if (xml) { const parts: string[] = []; eachElement(xml, 't', 20_000, (inner) => parts.push(xmlText(inner, []))); env.addText(`${entry} › ${safeSegment(ss, 160)}`, 'text', parts.join('\n')); }
  }
  for (const n of capped(names.filter((x) => SHEET.test(x) || MACROSHEET.test(x)), LIMITS.maxSheets, 'sheets')) {
    if (env.budget.expired()) return;
    const xml = await load(n);
    if (!xml) continue;
    const where = `${entry} › ${safeSegment(n, 160)}`;
    const macro = MACROSHEET.test(n);
    const formulas: string[] = [];
    eachElement(xml, 'f', 3000, (inner) => { const t = xmlText(inner, []); if (t) formulas.push(t); });
    if (macro) eachElement(xml, 'v', 3000, (inner) => { const t = xmlText(inner, []); if (t && !/^-?\d+(\.\d+)?$/.test(t)) formulas.push(t); });
    if (formulas.length) env.addText(where, 'formula', formulas.join('\n'));
  }

  /* PowerPoint */
  for (const n of capped(names.filter((x) => SLIDE.test(x)), LIMITS.maxSlides, 'slides')) {
    if (env.budget.expired()) return;
    const xml = await load(n);
    if (xml) env.addText(`${entry} › ${safeSegment(n, 160)}`, 'text', xmlText(xml, ['a:p']));
  }
}

/** ODF (odt / ods / odp) and JAR: content text, links, form targets, scripts and manifests. */
export async function extractOdf(env: Env, zip: ZipView, entry: string): Promise<void> {
  const names = zip.names;
  const load = async (n: string): Promise<string | null> => { const b = await zip.get(n); return b ? decodeText(b, 2_000_000).text : null; };
  const scripts = names.filter((n) => /^(?:Basic|Scripts)\//i.test(n) && !n.endsWith('/'));
  if (scripts.length) env.addFact({ id: 'odf-script', entry, detail: scripts.slice(0, 5).join(', ') });
  const readable = scripts.filter((x) => /\.(?:xml|py|js|bsh|java|bas)$/i.test(x));
  if (readable.length > LIMITS.maxOdfScripts) env.budget.trip('odf-scripts', `${readable.length} script parts; only the first ${LIMITS.maxOdfScripts} were read.`);
  for (const n of readable.slice(0, LIMITS.maxOdfScripts)) {
    const t = await load(n);
    if (t) env.addText(`${entry} › ${safeSegment(n, 160)}`, 'macro', xmlText(t, ['script:module']));
  }
  const content = names.find((n) => /^content\.xml$/i.test(n));
  if (content) {
    const xml = await load(content);
    if (xml) {
      const where = `${entry} › ${safeSegment(content, 160)}`;
      eachTagSafe(xml, ['text:a', 'draw:a', 'draw:object', 'draw:image', 'form:form', 'script:event-listener'], 3000, (tag, a) => {
        const href = a['xlink:href'] ?? '';
        if (tag === 'script:event-listener') { env.addFact({ id: 'odf-script-event', entry: where, detail: `${a['script:event-name'] ?? ''} → ${(a['xlink:href'] ?? '').slice(0, 200)}` }); return; }
        if (/^https?:\/\//i.test(href)) env.addUrl({ raw: href, kind: tag === 'form:form' ? 'form-action' : tag === 'text:a' || tag === 'draw:a' ? 'hyperlink' : 'relationship', entry: where });
        if (/^(?:file:|\\\\)/i.test(href)) env.addFact({ id: 'unc-target', entry: where, detail: href.slice(0, 300), data: { type: tag, target: href.slice(0, 600) } });
      });
      env.addText(where, 'text', xmlText(xml, ['text:p', 'text:h']));
    }
  }
  const manifest = names.find((n) => /^META-INF\/MANIFEST\.MF$/i.test(n));
  if (manifest) {
    const t = await load(manifest);
    if (t) {
      const main = /^(Main-Class|Launcher-Agent-Class|Premain-Class):\s*(.+)$/im.exec(t);
      if (main) env.addFact({ id: 'jar-main', entry: `${entry} › ${safeSegment(manifest, 160)}`, detail: `${main[1]}: ${main[2].trim().slice(0, 120)}` });
    }
  }
}
