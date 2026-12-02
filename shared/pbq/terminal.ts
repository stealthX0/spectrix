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
  '  grep [-i] [-v] [-c] [-n] TEXT [FILE]   lines containing TEXT (plain text, not a regex)',
  '  head [-n N] / tail [-n N]  first or last N lines (default 10)',
  '  wc -l                      count lines',
  '  sort [-r] [-n] [-u] [-t CHAR] [-k N]   sort lines (by field N)',
  '  uniq [-c] [-d]             collapse repeated lines (count; only repeated)',
  '  cut -d CHAR -f N[,M|N-M]   pick fields split on CHAR',
  "  awk [-F CHAR] '{print $N}' pick fields ($0 = whole line)",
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
      let endOpts = false;
      for (const a of args) {
        if (a === '--' && !endOpts) { endOpts = true; continue; }
        // Options may come before or after TEXT (as in GNU grep); after "--" everything is TEXT or a file.
        if (!endOpts && /^-[a-zA-Z]+$/.test(a)) {
          for (const c of a.slice(1)) {
            if (c === 'E' || c === 'P') return { out: [], error: 'grep: TEXT is matched as plain text here; -E and -P regular expressions are not supported' };
            if (!'ivcnF'.includes(c)) return { out: [], error: `grep: unsupported option -${c} (use -i, -v, -c or -n)` };
            flags.add(c);
          }
        } else rest.push(a);
      }
      if (!rest.length) return { out: [], error: 'grep: missing TEXT to search for' };
      const [pat, name] = rest;
      const lines = src(name);
      if (!Array.isArray(lines)) return lines;
      const ci = flags.has('i');
      const p = ci ? pat.toLowerCase() : pat;
      const hit = lines.map((l, i) => ({ l, n: i + 1 })).filter(({ l }) => (ci ? l.toLowerCase() : l).includes(p) !== flags.has('v'));
      if (flags.has('c')) return { out: [String(hit.length)] };
      return { out: hit.map(({ l, n }) => (flags.has('n') ? `${n}:${l}` : l)) };
    }
    case 'head':
    case 'tail': {
      let n = 10; let name: string | undefined;
      for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === '-n') { const v = args[++i]; if (!/^\d+$/.test(v ?? '')) return { out: [], error: `${cmd}: -n needs a number` }; n = num(v, 10); }
        else if (/^-n\d+$/.test(a)) n = num(a.slice(2), 10);
        else if (/^-\d+$/.test(a)) n = num(a.slice(1), 10);
        else if (a.startsWith('-')) return { out: [], error: `${cmd}: unsupported option ${a} (use -n N)` };
        else name = a;
      }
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
      let r = false; let nflag = false; let u = false; let key = 0; let sep: string | null = null; let name: string | undefined;
      for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === '-k' || a === '-t') { const v = args[++i] ?? ''; if (a === '-t') sep = v; else key = num(v.split(',')[0], 0); continue; }
        if (/^-k\d+/.test(a)) { key = num(a.slice(2).split(',')[0], 0); continue; }
        if (/^-t./.test(a)) { sep = a.slice(2); continue; }
        if (/^-[a-z]+$/.test(a)) {
          for (const c of a.slice(1)) { if (c === 'r') r = true; else if (c === 'n') nflag = true; else if (c === 'u') u = true; else return { out: [], error: `sort: unsupported option -${c} (use -r, -n, -u, -k N, -t CHAR)` }; }
          continue;
        }
        name = a;
      }
      if (sep !== null && sep.length !== 1) return { out: [], error: 'sort: -t needs exactly one character' };
      const lines = src(name);
      if (!Array.isArray(lines)) return lines;
      const field = (s: string) => (key > 0 ? ((sep !== null ? s.split(sep) : s.trim().split(/\s+/))[key - 1] ?? '') : s);
      const lead = (s: string) => { const m = /^\s*(-?\d+(?:\.\d+)?)/.exec(s); return m ? Number(m[1]) : 0; };
      const cmpStr = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
      let sorted = [...lines].sort((a, b) => (nflag ? lead(field(a)) - lead(field(b)) : 0) || cmpStr(field(a), field(b)) || cmpStr(a, b));
      if (r) sorted = sorted.reverse();
      if (u) sorted = sorted.filter((l, i) => i === 0 || field(l) !== field(sorted[i - 1]));
      return { out: sorted };
    }
    case 'uniq': {
      let c = false; let d = false; let name: string | undefined;
      for (const a of args) {
        if (/^-[a-z]+$/.test(a)) { for (const ch of a.slice(1)) { if (ch === 'c') c = true; else if (ch === 'd') d = true; else return { out: [], error: `uniq: unsupported option -${ch} (use -c or -d)` }; } }
        else name = a;
      }
      const lines = src(name);
      if (!Array.isArray(lines)) return lines;
      const out: string[] = [];
      let prev: string | null = null; let count = 0;
      const flush = () => { if (prev !== null && (!d || count > 1)) out.push(c ? `${String(count).padStart(7)} ${prev}` : prev); };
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
        else if (a.startsWith('-')) return { out: [], error: `cut: unsupported option ${a} (use -d CHAR -f N)` };
        else name = a;
      }
      if (d.length !== 1) return { out: [], error: 'cut: -d needs exactly one character' };
      const fields: number[] = [];
      for (const part of f.split(',')) {
        const m = /^(\d+)(?:-(\d+))?$/.exec(part.trim());
        if (!m) continue;
        const a = num(m[1], 0); const b = m[2] ? Math.min(num(m[2], 0), a + 50) : a;
        for (let x = a; x <= b; x++) if (x > 0) fields.push(x);
      }
      if (!fields.length) return { out: [], error: 'cut: -f needs field numbers such as 1, 2,4 or 1-3' };
      const lines = src(name);
      if (!Array.isArray(lines)) return lines;
      return { out: lines.map((l) => { const parts = l.split(d); return fields.map((x) => parts[x - 1] ?? '').join(d); }) };
    }
    case 'awk': {
      let sep: string | null = null; let i = 0;
      if (args[0] === '-F') { sep = args[1] ?? ''; i = 2; } else if (args[0]?.startsWith('-F')) { sep = args[0].slice(2); i = 1; }
      if (sep !== null && sep.length !== 1) return { out: [], error: 'awk: -F needs exactly one character' };
      const prog = args[i] ?? '';
      const m = /^\{\s*print\s+((?:\$\d+\s*,?\s*)+)\}$/.exec(prog.trim());
      if (!m) return { out: [], error: "awk: only [-F CHAR] '{print $N}' (with one or more fields) is supported" };
      const idx = [...m[1].matchAll(/\$(\d+)/g)].map((x) => Number(x[1]));
      const lines = src(args[i + 1]);
      if (!Array.isArray(lines)) return lines;
      return { out: lines.map((l) => { const parts = sep !== null ? l.split(sep) : l.trim().split(/\s+/); return idx.map((k) => (k === 0 ? l : parts[k - 1] ?? '')).join(' '); }) };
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
