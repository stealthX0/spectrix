/**
 * RTF extraction: embedded objects (\objdata hex decoded and typed), equation objects, remote templates, field
 * instructions and the readable text. The hex payload is decoded to bytes only to recognise it; nothing is executed.
 */
import { hexToBytes, latin1, tidyLines } from '../decode';
import type { Env } from '../env';
import { LIMITS } from '../limits';

const MAX_RTF = LIMITS.maxRtfBytes;
const MAX_OBJ_HEX = LIMITS.maxRtfObjectHex;
const HEX = '0123456789abcdef';
const SKIP_DEST = /^\\(?:fonttbl|colortbl|stylesheet|pict|objdata|info|themedata|datastore|latentstyles|xmlnstbl|listtable|listoverridetable|rsidtbl)\b/;

export function rtfToText(s: string, maxChars = 1_000_000): string {
  let out = '';
  const skipDepth: boolean[] = [];
  let skipping = false;
  for (let i = 0; i < s.length && out.length < maxChars; i++) {
    const c = s[i];
    if (c === '{') {
      const rest = s.slice(i + 1, i + 40);
      const dest = rest.startsWith('\\*') || SKIP_DEST.test(rest);
      skipDepth.push(skipping);
      if (dest) skipping = true;
    } else if (c === '}') skipping = skipDepth.pop() ?? false;
    else if (c === '\\') {
      const m = /^\\([a-zA-Z]{1,32})(-?\d{1,6})? ?/.exec(s.slice(i, i + 48));
      if (m) {
        if (!skipping) {
          if (m[1] === 'par' || m[1] === 'line' || m[1] === 'row') out += '\n';
          else if (m[1] === 'tab' || m[1] === 'cell') out += '\t';
          else if (m[1] === 'u' && m[2]) { const n = Number(m[2]); out += String.fromCharCode(n < 0 ? n + 65536 : n); i += m[0].length; if (s[i] === '?') i++; i--; continue; }
        }
        i += m[0].length - 1;
      } else if (s[i + 1] === "'" && !skipping) { out += String.fromCharCode(parseInt(s.slice(i + 2, i + 4), 16) || 63); i += 3; }
      else i++;
    } else if (!skipping && c !== '\r' && c !== '\n') out += c;
  }
  return tidyLines(out);
}

/** OLE1 object header: class name and the start of the native data. */
function ole1(b: Uint8Array): { className: string; native: Uint8Array | null } {
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  if (b.length < 20 || dv.getUint32(0, true) !== 0x501) return { className: '', native: null };
  let p = 8;
  const readStr = (): string => {
    if (p + 4 > b.length) return '';
    const n = dv.getUint32(p, true);
    p += 4;
    if (n > 512 || p + n > b.length) { p = b.length; return ''; }
    const s = latin1(b.subarray(p, p + Math.max(0, n - 1)));
    p += n;
    return s;
  };
  const className = readStr();
  readStr(); // topic
  readStr(); // item
  if (p + 4 > b.length) return { className, native: null };
  const n = dv.getUint32(p, true);
  p += 4;
  return { className, native: n > 0 && p + n <= b.length ? b.subarray(p, p + n) : b.subarray(p) };
}

export async function extractRtf(env: Env, entry: string, bytes: Uint8Array): Promise<void> {
  if (bytes.length > MAX_RTF) {
    env.budget.trip('rtf-size', `The RTF is larger than ${Math.round(MAX_RTF / 1048576)} MB; only the first ${Math.round(MAX_RTF / 1048576)} MB were read.`);
    env.notOpened(entry, `${Math.round((bytes.length - MAX_RTF) / 1048576)} MB at the end of the RTF were not read (size limit)`);
  }
  const s = latin1(bytes.subarray(0, Math.min(bytes.length, MAX_RTF)));
  const has = (re: RegExp) => re.test(s);
  if (has(/\\objupdate\b/i)) env.addFact({ id: 'rtf-objupdate', entry });
  if (has(/\\objautlink\b|\\objlink\b/i)) env.addFact({ id: 'rtf-linked-object', entry });
  for (const m of s.matchAll(/\\objclass\s+([^\\}\s]{1,80})/gi)) {
    env.addFact({ id: /equation/i.test(m[1]) ? 'rtf-equation' : 'rtf-object', entry, detail: m[1] });
    if (env.facts.length > 50) break;
  }
  const tpl = /\\\*\\(?:template|attachedtemplate)\s*\{?\\?\*?\s*([^\r\n}]{3,600})/i.exec(s);
  if (tpl && /^https?:\/\//i.test(tpl[1].trim())) { env.addFact({ id: 'rtf-template', entry, detail: tpl[1].trim().slice(0, 300) }); env.addUrl({ raw: tpl[1].trim(), kind: 'template', entry }); }

  const fields: string[] = [];
  for (const m of s.matchAll(/\\fldinst\s*\{?([^}]{3,1500})\}/gi)) {
    if (fields.length >= LIMITS.maxRtfFields) { env.budget.trip('rtf-fields', `More than ${LIMITS.maxRtfFields} fields in the RTF; the rest were not read.`); break; }
    fields.push(m[1].replace(/\\[a-z]+\d* ?/gi, ' ').trim());
  }
  if (fields.length) env.addText(entry, 'field', fields.join('\n'));

  /* \objdata: hex of an OLE object */
  let from = 0;
  let objs = 0;
  for (;;) {
    const i = s.indexOf('\\objdata', from);
    if (i < 0) break;
    if (objs >= LIMITS.maxRtfObjects) { env.budget.trip('rtf-objects', `More than ${LIMITS.maxRtfObjects} embedded objects in the RTF; the rest were not decoded.`); break; }
    let j = i + 8;
    let hex = '';
    for (; j < s.length && hex.length < MAX_OBJ_HEX; j++) {
      const c = s.charCodeAt(j);
      if ((c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)) hex += s[j];
      else if (c === 32 || c === 10 || c === 13 || c === 9) continue;
      else if (c === 92) { // a control word inside the hex run (\par and friends): skip it; \binN carries N raw bytes
        let k = j + 1;
        while (k < s.length && k - j < 34 && /[a-zA-Z]/.test(s[k])) k++;
        const word = s.slice(j + 1, k);
        let d = k;
        while (d < s.length && d - k < 10 && /[-\d]/.test(s[d])) d++;
        if (word === 'bin' && d > k) {
          const len = Math.max(0, Math.min(Number(s.slice(k, d)) || 0, MAX_OBJ_HEX / 2 - hex.length / 2, s.length - d - (s[d] === ' ' ? 1 : 0)));
          const at = d + (s[d] === ' ' ? 1 : 0);
          const parts: string[] = [];
          for (let q = at; q < at + len; q++) { const b = s.charCodeAt(q) & 255; parts.push(HEX[b >> 4] + HEX[b & 15]); }
          hex += parts.join('');
          if (len) env.addFact({ id: 'rtf-bin-object', entry, detail: `${len} raw bytes in \\bin` });
          j = at + len - 1;
        } else j = d - 1; // the word and its numeric parameter
      } else break; // "}" or anything else ends the run
    }
    if (hex.length >= MAX_OBJ_HEX) env.budget.trip('rtf-object-bytes', `An embedded RTF object was cut at ${Math.round(MAX_OBJ_HEX / 2 / 1048576)} MB.`);
    from = Math.max(j, i + 8);
    objs++;
    env.addFact({ id: 'rtf-objdata', entry, detail: `object ${objs}: ${Math.floor(hex.length / 2)} bytes` });
    const decoded = hexToBytes(hex, 4 * 1024 * 1024);
    if (!decoded.length) continue;
    const o = ole1(decoded);
    if (o.className) env.addFact({ id: /equation/i.test(o.className) ? 'rtf-equation' : /^package$/i.test(o.className) ? 'rtf-package' : 'rtf-object', entry, detail: o.className });
    const native = o.native ?? decoded;
    const magic = native[0] === 0x4d && native[1] === 0x5a ? 'executable (MZ)' : native[0] === 0xd0 && native[1] === 0xcf ? 'OLE file' : native[0] === 0x50 && native[1] === 0x4b ? 'ZIP' : null;
    let found = magic;
    // an executable can sit later in the blob, after a wrapper header
    if (!found) {
      const head = latin1(decoded.subarray(0, Math.min(decoded.length, 65_536)));
      if (/MZ[\s\S]{40,200}This program cannot be run/.test(head)) found = 'executable (MZ) inside the object';
    }
    if (found) {
      env.addFact({ id: 'rtf-payload', entry, detail: `object ${objs} holds ${found}`, data: { magic: found } });
      await env.child(`rtf-object-${objs}.bin`, native, 'embedded RTF object');
    }
  }
  env.addText(entry, 'text', rtfToText(s));
}
