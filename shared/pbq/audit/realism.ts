/**
 * Data-realism checks over rendered exhibits (audit B4): ports in range, calendar-valid timestamps, HTTP status codes
 * consistent with response sizes, sane byte counts, CVSS vectors that compute to the score shown next to them, email
 * headers that agree with each other (Received chain dates, From vs header.from, DKIM d= vs header.d, DMARC verdict vs
 * aligned SPF/DKIM results) and Nmap port states. Pure: no clock, no DOM.
 */
import { baseScore, parseVector } from '../engines/cvss';
import { parseIso } from '../engines/time';
import type { Artifact, GeneratedPbq } from '../types';

const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const p2 = (n: number) => String(n).padStart(2, '0');

function portProblems(a: Artifact, l: string, n: number): string[] {
  const p: string[] = [];
  const ports = [
    ...[...l.matchAll(/(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}:(\d+)\b/g)].map((m) => m[1]),
    ...[...l.matchAll(/\b(?:port|[SD]PT=|dpt=|spt=|dport=|sport=)\s*(\d+)\b/gi)].map((m) => m[1]),
    ...[...l.matchAll(/(?<![\w.])(\d+)\/(?:tcp|udp)\b/g)].map((m) => m[1]),
  ];
  for (const x of ports) { const v = Number(x); if (!(v >= 1 && v <= 65535)) p.push(`exhibit ${a.id}:${n} port ${x} out of range`); }
  return p;
}

function timestampProblems(a: Artifact, l: string, n: number): string[] {
  const p: string[] = [];
  for (const m of l.matchAll(/\b(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})/g)) {
    const [y, mo, d, h, mi, s] = m.slice(1).map(Number);
    const t = Date.UTC(y, mo - 1, d, h, mi, s);
    const x = new Date(t);
    if (x.getUTCMonth() !== mo - 1 || x.getUTCDate() !== d || h > 23 || mi > 59 || s > 59) p.push(`exhibit ${a.id}:${n} invalid timestamp ${m[0]}`);
  }
  for (const m of l.matchAll(/\b(\d{2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) [+-]\d{4}/g)) {
    const mo = MON.indexOf(m[2]);
    const x = new Date(Date.UTC(+m[3], mo, +m[1]));
    if (mo < 0 || x.getUTCDate() !== +m[1] || +m[4] > 23 || +m[5] > 59 || +m[6] > 59) p.push(`exhibit ${a.id}:${n} invalid CLF timestamp ${m[0]}`);
  }
  return p;
}

/** HTTP request lines (combined log or proxy style): "... METHOD path HTTP/x" STATUS SIZE or METHOD URL STATUS SIZE. */
function httpProblems(a: Artifact, l: string, n: number): string[] {
  const p: string[] = [];
  const m = /"(?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH) [^"]*" (\d{3}) (\d+|-)/.exec(l) ?? /\b(?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH) \S+ (\d{3}) (\d+|-)(?:\s|$)/.exec(l);
  if (!m) return p;
  const status = Number(m[1]);
  const size = m[2] === '-' ? 0 : Number(m[2]);
  if (status < 100 || status > 599) p.push(`exhibit ${a.id}:${n} HTTP status ${status} invalid`);
  if ((status === 204 || status === 304) && size > 0) p.push(`exhibit ${a.id}:${n} HTTP ${status} with a ${size}-byte body`);
  if (status >= 300 && status < 400 && size > 5000) p.push(`exhibit ${a.id}:${n} redirect ${status} with a ${size}-byte body`);
  if (size > 5e9) p.push(`exhibit ${a.id}:${n} response size ${size} implausible`);
  return p;
}

function byteProblems(a: Artifact, l: string, n: number): string[] {
  const p: string[] = [];
  for (const m of l.matchAll(/\b(?:bytes(?:_in|_out|_sent|_recv)?|sent|recv|received)[=:]\s*(-?[\d.]+)/gi)) {
    const v = Number(m[1]);
    if (!Number.isInteger(v) || v < 0 || v > 1e11) p.push(`exhibit ${a.id}:${n} byte count ${m[1]} implausible`);
  }
  return p;
}

function cvssProblems(a: Artifact, l: string, n: number): string[] {
  const p: string[] = [];
  const m = /(CVSS:3\.[01]\/[A-Z:\/]+)/.exec(l);
  if (!m) return p;
  const v = parseVector(m[1]);
  if (!v) { p.push(`exhibit ${a.id}:${n} unparsable CVSS vector ${m[1]}`); return p; }
  // A score shown on the same line after the vector, e.g. "... CVSS:3.1/AV:N/... 9.8".
  const after = l.slice((m.index ?? 0) + m[1].length);
  const s = /^\s*\|?\s*(\d{1,2}\.\d)\b/.exec(after) ?? /(?:score|base)\D{0,3}(\d{1,2}\.\d)\b/i.exec(after);
  if (s && Number(s[1]) !== baseScore(v)) p.push(`exhibit ${a.id}:${n} CVSS ${m[1]} computes to ${baseScore(v)}, exhibit says ${s[1]}`);
  return p;
}

const NMAP_STATES = new Set(['open', 'closed', 'filtered', 'unfiltered', 'open|filtered', 'closed|filtered']);
function nmapProblems(a: Artifact, l: string, n: number): string[] {
  const m = /^(\d+)\/(tcp|udp)\s+(\S+)\s+\S+/.exec(l.trim());
  if (!m || a.lines.every((x) => !/^PORT\s+STATE\s+SERVICE/.test(x.trim()))) return [];
  return NMAP_STATES.has(m[3]) ? [] : [`exhibit ${a.id}:${n} Nmap state "${m[3]}" is not an Nmap state`];
}

const org = (d: string) => d.toLowerCase().split('.').slice(-2).join('.');
function emailProblems(a: Artifact): string[] {
  if (a.kind !== 'email') return [];
  const p: string[] = [];
  const recv = a.lines.filter((l) => /^Received:/.test(l));
  const dates = recv.map((l) => /; \w{3}, (\d{1,2}) (\w{3}) (\d{4}) (\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})/.exec(l)).map((m) => m
    ? Date.UTC(+m[3], MON.indexOf(m[2]), +m[1], +m[4], +m[5], +m[6]) - (m[7] === '-' ? -1 : 1) * (+m[8] * 60 + +m[9]) * 60_000 : null);
  for (let i = 1; i < dates.length; i++) {
    const [newer, older] = [dates[i - 1], dates[i]];
    if (newer !== null && older !== null && older > newer) p.push(`exhibit ${a.id}: Received headers are not newest-first (header ${i + 1} is later than header ${i})`);
  }
  const from = /^From:.*<[^@>]+@([^>]+)>/m.exec(a.lines.join('\n'))?.[1] ?? /^From:\s*\S+@(\S+)/m.exec(a.lines.join('\n'))?.[1];
  const ar = a.lines.find((l) => /^Authentication-Results:/.test(l));
  if (ar && from) {
    const hf = /header\.from=(\S+?)(?:;|\s|$)/.exec(ar)?.[1];
    if (hf && hf.toLowerCase() !== from.toLowerCase()) p.push(`exhibit ${a.id}: header.from=${hf} but From: is @${from}`);
    const spf = /spf=(\w+)/.exec(ar)?.[1];
    const mailfrom = /smtp\.mailfrom=(\S+?)(?:;|\s|$)/.exec(ar)?.[1]?.replace(/^.*@/, '');
    const dkim = /dkim=(\w+)/.exec(ar)?.[1];
    const hd = /header\.d=(\S+?)(?:;|\s|$)/.exec(ar)?.[1];
    const dmarc = /dmarc=(\w+)/.exec(ar)?.[1];
    const aligned = (spf === 'pass' && !!mailfrom && org(mailfrom) === org(from)) || (dkim === 'pass' && !!hd && org(hd) === org(from));
    if (dmarc === 'pass' && !aligned) p.push(`exhibit ${a.id}: dmarc=pass without an aligned SPF or DKIM pass`);
    if (dmarc === 'fail' && aligned) p.push(`exhibit ${a.id}: dmarc=fail although SPF or DKIM passed aligned`);
    const sig = a.lines.find((l) => /^DKIM-Signature:/.test(l));
    const sd = sig ? /\bd=([^;\s]+)/.exec(sig)?.[1] : undefined;
    if (sd && hd && sd.toLowerCase() !== hd.toLowerCase()) p.push(`exhibit ${a.id}: DKIM-Signature d=${sd} but header.d=${hd}`);
    if (dkim === 'none' && sig) p.push(`exhibit ${a.id}: dkim=none but the message carries a DKIM-Signature`);
  }
  const date = a.lines.find((l) => /^Date:/.test(l));
  if (date && dates.length) {
    const m = /(\d{1,2}) (\w{3}) (\d{4}) (\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})/.exec(date);
    const t = m ? Date.UTC(+m[3], MON.indexOf(m[2]), +m[1], +m[4], +m[5], +m[6]) - (m[7] === '-' ? -1 : 1) * (+m[8] * 60 + +m[9]) * 60_000 : null;
    const first = dates[dates.length - 1];
    if (t !== null && first !== null && t > first + 60_000) p.push(`exhibit ${a.id}: Date: is after the first Received hop`);
  }
  return p;
}

/** Aligned tables: check port, byte and status columns by header name (cells are separated by 2+ spaces). */
function tableProblems(a: Artifact): string[] {
  if (a.kind !== 'table' || a.lines.length < 3 || !/^-{2,}(\s+-{2,})*\s*$/.test(a.lines[1])) return [];
  const head = a.lines[0].trim().split(/\s{2,}/).map((h) => h.toLowerCase());
  const col = (re: RegExp) => head.flatMap((h, i) => (re.test(h) ? [i] : []));
  const ports = col(/^(d|s|dst_|src_|dest )?port$|^dport$|^sport$/);
  const bytes = col(/bytes|^size$|^sent$|^received$/);
  const p: string[] = [];
  a.lines.slice(2).forEach((l, i) => {
    const c = l.trim().split(/\s{2,}/);
    if (c.length !== head.length) return;
    for (const j of ports) if (/^\d+$/.test(c[j]) && !(+c[j] >= 1 && +c[j] <= 65535)) p.push(`exhibit ${a.id}:${i + 3} port ${c[j]} out of range`);
    for (const j of bytes) if (/^-?\d+(\.\d+)?$/.test(c[j]) && (!Number.isInteger(+c[j]) || +c[j] < 0)) p.push(`exhibit ${a.id}:${i + 3} byte count ${c[j]} implausible`);
  });
  return p;
}

export function realismProblems(pbq: GeneratedPbq): string[] {
  const p: string[] = [];
  for (const a of pbq.artifacts) {
    a.lines.forEach((l, i) => {
      const n = i + 1;
      p.push(...portProblems(a, l, n), ...timestampProblems(a, l, n), ...httpProblems(a, l, n), ...byteProblems(a, l, n), ...cvssProblems(a, l, n), ...nmapProblems(a, l, n));
    });
    p.push(...emailProblems(a), ...tableProblems(a));
  }
  return p;
}

/** Exposed for tests: an ISO timestamp is a real calendar instant. */
export const isoValid = (s: string) => {
  const t = parseIso(s);
  if (t === null) return false;
  const d = new Date(t);
  return /Z$|[+-]\d{2}:\d{2}$/.test(s) || `${d.getUTCFullYear()}-${p2(d.getUTCMonth() + 1)}-${p2(d.getUTCDate())}` === s.slice(0, 10);
};
