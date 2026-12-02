/**
 * Simulated terminal for the "terminal" question type: a tiny, pure command subset over exhibit text. No eval, no real
 * shell, no regular expressions built from user input (grep matches fixed strings), bounded input and output.
 */

export const TERM_LIMITS = { input: 300, stages: 8, outLines: 400 } as const;
export interface TermFile { name: string; lines: string[] }
export interface TermResult { out: string[]; error?: string }

/** Exhibit "A" becomes file "exhibit_a.txt". */
export const fileName = (exhibitId: string) => `exhibit_${exhibitId.toLowerCase()}.txt`;

export const TERM_HELP = [
  'Commands (join with |):',
  '  ls                         list files',
  '  cat FILE                   print a file',
  '  grep [-i] [-v] [-c] TEXT [FILE]   lines containing TEXT (plain text, not a regex)',
  '  head [-n N] / tail [-n N]  first or last N lines (default 10)',
  '  wc -l                      count lines',
  '  sort [-r] [-n] / uniq [-c] sort lines; collapse repeated lines',
  '  cut -d CHAR -f N[,M]       pick fields split on CHAR',
  "  awk '{print $N}'           pick whitespace-separated fields ($0 = whole line)",
  '  clear                      clear the screen',
];

/** Splits a command line into tokens, honouring single and double quotes. */
export function tokenize(s: string): string[] | null {
  const out: string[] = [];
  let cur = '';
  let q: '"' | "'" | null = null;
  let has = false;
  for (const ch of s) {
    if (q) { if (ch === q) q = null; else cur += ch; continue; }
    if (ch === '"' || ch === "'") { q = ch; has = true; continue; }
    if (/\s/.test(ch)) { if (has || cur) { out.push(cur); cur = ''; has = false; } continue; }
    cur += ch; has = true;
  }
  if (q) return null;
  if (has || cur) out.push(cur);
  return out;
}

/** Splits on | outside quotes. */
function splitPipes(s: string): string[] | null {
  const parts: string[] = [];
  let cur = '';
  let q: string | null = null;
  for (const ch of s) {
    if (q) { if (ch === q) q = null; cur += ch; continue; }
    if (ch === '"' || ch === "'") { q = ch; cur += ch; continue; }
    if (ch === '|') { parts.push(cur); cur = ''; continue; }
    cur += ch;
  }
  if (q) return null;
  parts.push(cur);
  return parts.map((p) => p.trim());
}

const num = (s: string | undefined, def: number) => { const n = Number(s); return Number.isInteger(n) && n >= 0 && n <= 100000 ? n : def; };

function stage(argv: string[], input: string[] | null, files: readonly TermFile[]): TermResult {
  const [cmd, ...args] = argv;
  const file = (name: string): string[] | null => files.find((f) => f.name === name)?.lines ?? null;
  const src = (name?: string): string[] | TermResult => {
    if (name !== undefined) { const f = file(name); return f ?? { out: [], error: `${cmd}: ${name}: no such file (try ls)` }; }
    if (input) return input;
    return { out: [], error: `${cmd}: needs a file or piped input` };
  };
  const take = (x: string[] | TermResult) => (Array.isArray(x) ? { out: x } : x);
  switch (cmd) {
    case 'ls': return { out: files.map((f) => f.name) };
    case 'help': return { out: [...TERM_HELP] };
    case 'cat': {
      if (!args.length) return take(src());
      const out: string[] = [];
      for (const a of args) { const f = file(a); if (!f) return { out: [], error: `cat: ${a}: no such file (try ls)` }; out.push(...f); }
      return { out };
    }
    case 'grep': {
      const flags = new Set<string>();
      const rest: string[] = [];
      for (const a of args) { if (/^-[ivc]+$/.test(a)) for (const c of a.slice(1)) flags.add(c); else rest.push(a); }
      if (!rest.length) return { out: [], error: 'grep: missing TEXT to search for' };
      const [pat, name] = rest;
      const lines = src(name);
      if (!Array.isArray(lines)) return lines;
      const ci = flags.has('i');
      const p = ci ? pat.toLowerCase() : pat;
      const hit = lines.filter((l) => (ci ? l.toLowerCase() : l).includes(p) !== flags.has('v'));
      return { out: flags.has('c') ? [String(hit.length)] : hit };
    }
    case 'head':
    case 'tail': {
      let n = 10; let name: string | undefined;
      for (let i = 0; i < args.length; i++) { if (args[i] === '-n') n = num(args[++i], 10); else if (/^-\d+$/.test(args[i])) n = num(args[i].slice(1), 10); else name = args[i]; }
      const lines = src(name);
      if (!Array.isArray(lines)) return lines;
      return { out: cmd === 'head' ? lines.slice(0, n) : lines.slice(Math.max(0, lines.length - n)) };
    }
    case 'wc': {
      if (args[0] !== '-l') return { out: [], error: 'wc: only wc -l is supported' };
      const lines = src(args[1]);
      if (!Array.isArray(lines)) return lines;
      return { out: [String(lines.length)] };
    }
    case 'sort': {
      const fl = args.filter((a) => /^-[a-z]+$/.test(a)).join('');
      const r = fl.includes('r'); const nflag = fl.includes('n');
      const name = args.find((a) => !a.startsWith('-'));
      const lines = src(name);
      if (!Array.isArray(lines)) return lines;
      const lead = (s: string) => { const m = /^\s*(-?\d+(?:\.\d+)?)/.exec(s); return m ? Number(m[1]) : 0; };
      const sorted = [...lines].sort((a, b) => (nflag ? lead(a) - lead(b) : 0) || (a < b ? -1 : a > b ? 1 : 0));
      return { out: r ? sorted.reverse() : sorted };
    }
    case 'uniq': {
      const c = args.some((a) => /^-[a-z]*c/.test(a));
      const lines = src(args.find((a) => !a.startsWith('-')));
      if (!Array.isArray(lines)) return lines;
      const out: string[] = [];
      let prev: string | null = null; let count = 0;
      const flush = () => { if (prev !== null) out.push(c ? `${String(count).padStart(7)} ${prev}` : prev); };
      for (const l of lines) { if (l === prev) count++; else { flush(); prev = l; count = 1; } }
      flush();
      return { out };
    }
    case 'cut': {
      let d = '\t'; let f = ''; let name: string | undefined;
      for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === '-d') d = args[++i] ?? ''; else if (a.startsWith('-d')) d = a.slice(2);
        else if (a === '-f') f = args[++i] ?? ''; else if (a.startsWith('-f')) f = a.slice(2);
        else name = a;
      }
      if (d.length !== 1) return { out: [], error: 'cut: -d needs exactly one character' };
      const fields = f.split(',').map((x) => num(x, 0)).filter((x) => x > 0);
      if (!fields.length) return { out: [], error: 'cut: -f needs field numbers such as 1 or 2,4' };
      const lines = src(name);
      if (!Array.isArray(lines)) return lines;
      return { out: lines.map((l) => { const parts = l.split(d); return fields.map((x) => parts[x - 1] ?? '').join(d); }) };
    }
    case 'awk': {
      const prog = args[0] ?? '';
      const m = /^\{\s*print\s+((?:\$\d+\s*,?\s*)+)\}$/.exec(prog.trim());
      if (!m) return { out: [], error: "awk: only '{print $N}' (with one or more fields) is supported" };
      const idx = [...m[1].matchAll(/\$(\d+)/g)].map((x) => Number(x[1]));
      const lines = src(args[1]);
      if (!Array.isArray(lines)) return lines;
      return { out: lines.map((l) => { const parts = l.trim().split(/\s+/); return idx.map((i) => (i === 0 ? l : parts[i - 1] ?? '')).join(' '); }) };
    }
    default: return { out: [], error: `${cmd}: command not found (type help)` };
  }
}

/** Runs one command line over the files. */
export function runCommand(line: string, files: readonly TermFile[]): TermResult {
  const s = line.trim();
  if (!s) return { out: [] };
  if (s.length > TERM_LIMITS.input) return { out: [], error: `input is limited to ${TERM_LIMITS.input} characters` };
  const parts = splitPipes(s);
  if (!parts) return { out: [], error: 'unclosed quote' };
  if (parts.length > TERM_LIMITS.stages) return { out: [], error: `at most ${TERM_LIMITS.stages} commands per pipeline` };
  let data: string[] | null = null;
  for (const p of parts) {
    const argv = tokenize(p);
    if (!argv) return { out: [], error: 'unclosed quote' };
    if (!argv.length) return { out: [], error: 'empty command in pipeline' };
    const r = stage(argv, data, files);
    if (r.error) return r;
    data = r.out;
  }
  const out = data ?? [];
  return out.length > TERM_LIMITS.outLines ? { out: [...out.slice(0, TERM_LIMITS.outLines), `… ${out.length - TERM_LIMITS.outLines} more lines`] } : { out };
}

/** Normalizes a typed answer for comparison: trimmed, lower case, single spaces. */
export const normalizeAnswer = (s: string | undefined) => (s ?? '').trim().toLowerCase().replace(/\s+/g, ' ');
