/**
 * Simulated terminal over the task's exhibits (shared/pbq/terminal.ts). Output is rendered as text only; nothing is
 * evaluated and no real shell exists. History is per task and kept in component state.
 */
import { useEffect, useId, useRef, useState } from 'react';
import { fileName, runCommand, TERM_HELP, type TermFile } from '../../../shared/pbq/terminal';
import type { Artifact } from '../../../shared/pbq/types';

interface Entry { cmd: string; out: string[]; error?: string }
interface Session { hist: Entry[]; past: string[] }

/**
 * Output and command history survive moving to another task and back (the task card remounts). Kept in memory only, for
 * the last few terminals, keyed by task id plus a fingerprint of its exhibits so two PBQs with the same task id differ.
 */
const SESSIONS = new Map<string, Session>();
const keyFor = (taskId: string, files: TermFile[]) => `${taskId}|${files.map((f) => `${f.name}:${f.lines.length}:${f.lines[0] ?? ''}:${f.lines[f.lines.length - 1] ?? ''}`).join('|')}`;
const remember = (k: string, v: Session) => { SESSIONS.delete(k); SESSIONS.set(k, v); while (SESSIONS.size > 12) SESSIONS.delete(SESSIONS.keys().next().value!); };

export function Terminal({ taskId, exhibits }: { taskId: string; exhibits: readonly Artifact[] }) {
  const files: TermFile[] = exhibits.map((a) => ({ name: fileName(a.id), lines: a.lines }));
  const key = keyFor(taskId, files);
  const saved = SESSIONS.get(key);
  const [hist, setHist] = useState<Entry[]>(() => saved?.hist ?? [{ cmd: '', out: [`Files: ${files.map((f) => f.name).join(', ') || '(none)'}`, 'Type help for the supported commands.'] }]);
  const [line, setLine] = useState('');
  const [past, setPast] = useState<string[]>(() => saved?.past ?? []);
  useEffect(() => { remember(key, { hist, past }); }, [key, hist, past]);
  useEffect(() => { if (outRef.current) outRef.current.scrollTop = outRef.current.scrollHeight; }, []);
  const [cursor, setCursor] = useState<number | null>(null);
  const outRef = useRef<HTMLDivElement>(null);
  const inputId = useId();
  const run = () => {
    const cmd = line.trim();
    if (!cmd) return;
    setPast((p) => [...p.slice(-49), cmd]);
    setCursor(null);
    setLine('');
    if (cmd === 'clear') { setHist([]); return; }
    const r = cmd === 'help' ? { out: [...TERM_HELP] } : runCommand(cmd, files);
    setHist((h) => [...h.slice(-30), { cmd, out: r.out, error: r.error }]);
    window.requestAnimationFrame(() => { if (outRef.current) outRef.current.scrollTop = outRef.current.scrollHeight; });
  };
  const recall = (d: -1 | 1) => {
    if (!past.length) return;
    const next = cursor === null ? (d < 0 ? past.length - 1 : null) : cursor + d;
    if (next === null || next >= past.length) { setCursor(null); setLine(''); return; }
    const i = Math.max(0, next);
    setCursor(i);
    setLine(past[i]);
  };
  return (
    <div className="rounded-xl border border-line2 bg-black/40">
      <div ref={outRef} role="log" aria-live="polite" aria-label="Terminal output" className="max-h-72 overflow-auto p-2 font-mono text-[13px] leading-relaxed">
        {hist.map((e, i) => (
          <div key={`${taskId}-${i}`}>
            {e.cmd && <div className="whitespace-pre-wrap break-all text-teal"><span aria-hidden="true">$ </span>{e.cmd}</div>}
            {e.error && <div className="text-rose">{e.error}</div>}
            {e.out.map((l, j) => <div key={j} className="whitespace-pre break-normal text-fg">{l || ' '}</div>)}
          </div>
        ))}
      </div>
      <form className="flex items-center gap-2 border-t border-line2 p-2" onSubmit={(e) => { e.preventDefault(); run(); }}>
        <label htmlFor={inputId} className="font-mono text-teal">$<span className="sr-only">Terminal command</span></label>
        <input
          id={inputId}
          type="text"
          value={line}
          maxLength={300}
          autoComplete="off"
          autoCapitalize="off"
          spellCheck={false}
          placeholder="grep 'text' exhibit_a.txt | wc -l"
          onChange={(e) => setLine(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'ArrowUp') { e.preventDefault(); recall(-1); } if (e.key === 'ArrowDown') { e.preventDefault(); recall(1); } }}
          className="min-h-11 min-w-0 flex-1 rounded-lg border border-line2 bg-bg2 px-2 font-mono text-base text-fg"
        />
        <button type="submit" className="min-h-11 rounded-lg border border-line2 px-3 text-sm font-semibold hover:bg-white/[.05]">Run</button>
      </form>
    </div>
  );
}
