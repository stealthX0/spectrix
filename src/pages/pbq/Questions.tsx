/** Answer controls for each question type. They receive PublicTask data only (no key) until feedback is passed. */
import { useRef, useState } from 'react';
import type { Answer, Artifact, Diagram, PublicTask } from '../../../shared/pbq/types';
import { Btn } from './ui';
import { normalizeAnswer } from '../../../shared/pbq/terminal';
import { Terminal } from './Terminal';

export interface Feedback { key: Answer; explanations: Record<string, string> }
interface QProps { task: PublicTask; answer?: Answer; onAnswer: (a: Answer) => void; disabled: boolean; feedback?: Feedback; exhibits?: readonly Artifact[] }

const mark = (ok: boolean) => (ok ? '✓' : '✗');

function Choices({ task, answer, onAnswer, disabled, feedback }: QProps) {
  const multi = task.type === 'multi' || task.type === 'hotspot';
  const sel = new Set(answer?.ids ?? []);
  const toggle = (id: string) => {
    if (!multi) return onAnswer({ ids: [id] });
    const next = new Set(sel);
    if (next.has(id)) next.delete(id); else next.add(id);
    onAnswer({ ids: task.options.map((o) => o.id).filter((x) => next.has(x)) });
  };
  const keyIds = new Set(feedback?.key.ids ?? []);
  return (
    <fieldset className="space-y-2" disabled={disabled}>
      <legend className="sr-only">{task.prompt}</legend>
      {task.options.map((o) => {
        const on = sel.has(o.id);
        const isKey = keyIds.has(o.id);
        return (
          <div key={o.id}>
            <label className={`flex min-h-11 cursor-pointer touch-manipulation items-start gap-3 rounded-xl border px-3 py-2.5 ${on ? 'border-teal bg-teal/10' : 'border-line2'} ${disabled ? 'cursor-default' : 'hover:bg-overlay/[.03]'}`}>
              <input type={multi ? 'checkbox' : 'radio'} name={`q-${task.id}`} checked={on} onChange={() => toggle(o.id)} className="mt-1 size-5 shrink-0 accent-teal" />
              <span className={`min-w-0 flex-1 break-words ${task.concept === 'regex-filtering' ? 'break-all font-mono text-sm' : 'text-[15px]'}`}>{o.text}</span>
              {feedback && (isKey || on) && (
                <span className={`shrink-0 text-xs font-semibold ${isKey ? 'text-green' : 'text-rose'}`}>{isKey ? `${mark(true)} Correct answer` : `${mark(false)} Your choice`}</span>
              )}
            </label>
            {feedback && feedback.explanations[o.id] && <p className="ml-11 mt-1 text-sm text-muted">{feedback.explanations[o.id]}</p>}
          </div>
        );
      })}
    </fieldset>
  );
}

function Dropdowns({ task, answer, onAnswer, disabled, feedback }: QProps) {
  const rows = answer?.rows ?? {};
  return (
    <div className="space-y-3">
      {(task.rows ?? []).map((r) => {
        const want = feedback?.key.rows?.[r.id];
        const ok = want !== undefined && rows[r.id] === want;
        return (
          <div key={r.id} className="rounded-xl border border-line2 p-3">
            <label className="block">
              <span className="mb-1.5 block break-words font-mono text-sm">{r.label}</span>
              <select
                value={rows[r.id] ?? ''}
                disabled={disabled}
                onChange={(e) => onAnswer({ rows: { ...rows, [r.id]: e.target.value } })}
                className="min-h-11 w-full rounded-lg border border-line2 bg-bg2 px-2 text-base text-fg"
              >
                <option value="">Choose…</option>
                {task.options.map((o) => <option key={o.id} value={o.id}>{o.text}</option>)}
              </select>
            </label>
            {feedback && (
              <p className={`mt-1.5 text-sm ${ok ? 'text-green' : 'text-rose'}`}>
                {mark(ok)} {ok ? 'Correct' : `Correct answer: ${task.options.find((o) => o.id === want)?.text ?? ''}`}. <span className="text-muted">{feedback.explanations[r.id]}</span>
              </p>
            )}
          </div>
        );
      })}
    </div>
  );
}

function Matcher({ task, answer, onAnswer, disabled, feedback }: QProps) {
  const [picked, setPicked] = useState<string | null>(null);
  const rows = answer?.rows ?? {};
  const rowIds = (task.rows ?? []).map((r) => r.id);
  const rowBtnId = (rowId: string) => `m-${task.id}-${rowId}`;
  const assign = (choice: string) => {
    if (!picked) return;
    const next = { ...rows, [picked]: choice };
    onAnswer({ rows: next });
    // The category buttons disable once nothing is picked, which would drop keyboard focus to the page: move it to the
    // next row still unmatched (or back to this row).
    const after = rowIds.slice(rowIds.indexOf(picked) + 1).concat(rowIds).find((id) => !next[id]) ?? picked;
    setPicked(null);
    window.requestAnimationFrame(() => document.getElementById(rowBtnId(after))?.focus());
  };
  const clear = (rowId: string) => { const { [rowId]: _, ...rest } = rows; onAnswer({ rows: rest }); };
  return (
    <div className="space-y-3">
      <p className="text-sm text-muted">Tap an item, then tap the category it belongs to.</p>
      <ul className="space-y-2">
        {(task.rows ?? []).map((r) => {
          const val = rows[r.id];
          const want = feedback?.key.rows?.[r.id];
          const ok = want !== undefined && val === want;
          return (
            <li key={r.id} className={`rounded-xl border p-2.5 ${picked === r.id ? 'border-teal bg-teal/10' : 'border-line2'}`}>
              <div className="flex flex-wrap items-center gap-2">
                <button type="button" id={rowBtnId(r.id)} disabled={disabled} aria-pressed={picked === r.id} onClick={() => setPicked(picked === r.id ? null : r.id)} className="min-h-11 flex-1 touch-manipulation break-words rounded-lg px-2 text-left font-mono text-sm">
                  {picked === r.id ? '▶ ' : ''}{r.label}
                </button>
                <span className="text-sm">{val ? `→ ${task.options.find((o) => o.id === val)?.text ?? ''}` : '→ (not matched)'}</span>
                {val && !disabled && <Btn kind="ghost" onClick={() => clear(r.id)} aria-label={`Clear match for ${r.label}`}>Clear</Btn>}
              </div>
              {feedback && <p className={`mt-1 text-sm ${ok ? 'text-green' : 'text-rose'}`}>{mark(ok)} {ok ? 'Correct' : `Correct: ${task.options.find((o) => o.id === want)?.text ?? ''}`}. <span className="text-muted">{feedback.explanations[r.id]}</span></p>}
            </li>
          );
        })}
      </ul>
      {!disabled && (
        <div role="group" aria-label="Categories" className="flex flex-wrap gap-2">
          {task.options.map((o) => <Btn key={o.id} disabled={!picked} onClick={() => assign(o.id)}>{o.text}</Btn>)}
        </div>
      )}
    </div>
  );
}

function Ordering({ task, answer, onAnswer, disabled, feedback }: QProps) {
  const order = answer?.ids?.length ? answer.ids : task.options.map((o) => o.id);
  const label = (id: string) => task.options.find((o) => o.id === id)?.text ?? id;
  const move = (i: number, d: -1 | 1) => {
    const j = i + d;
    if (j < 0 || j >= order.length) return;
    const next = order.slice();
    [next[i], next[j]] = [next[j], next[i]];
    onAnswer({ ids: next });
    window.requestAnimationFrame(() => document.getElementById(`ord-${task.id}-${j}`)?.focus());
  };
  const keyOrder = feedback?.key.ids ?? [];
  // Pointer drag (mouse, pen or touch) via pointer capture on the handle; not the HTML5 drag-and-drop API.
  const listRef = useRef<HTMLOListElement>(null);
  const [drag, setDrag] = useState<{ from: number; to: number } | null>(null);
  /** Index the dragged item lands on: the number of other items whose midpoint is above the pointer. */
  const targetAt = (y: number, from: number) => {
    const items = Array.from(listRef.current?.children ?? []) as HTMLElement[];
    let c = 0;
    items.forEach((el, k) => { if (k === from) return; const r = el.getBoundingClientRect(); if (r.top + r.height / 2 < y) c++; });
    return c;
  };
  const moveTo = (from: number, to: number) => {
    if (from === to) return;
    const next = order.slice();
    const [x] = next.splice(from, 1);
    next.splice(to, 0, x);
    onAnswer({ ids: next });
  };
  return (
    <div className="space-y-2">
      <p className="text-sm text-muted">Drag the ⠿ handle, or use Up and Down (or Alt+Arrow keys on a focused item), to order the steps, first at the top.</p>
      {!answer?.ids?.length && !disabled && <Btn kind="ghost" onClick={() => onAnswer({ ids: order })}>Keep this order as my answer</Btn>}
      <ol ref={listRef} className="space-y-2">
        {order.map((id, i) => (
          <li key={id} className={`flex items-center gap-2 rounded-xl border p-2 ${drag?.from === i ? 'border-teal bg-teal/10 opacity-70' : drag && drag.to !== drag.from && drag.to === i ? 'border-teal' : 'border-line2'}`}>
            {!disabled && (
              <span
                aria-hidden="true"
                title="Drag to reorder"
                onPointerDown={(e) => { e.preventDefault(); e.currentTarget.setPointerCapture(e.pointerId); setDrag({ from: i, to: i }); }}
                onPointerMove={(e) => { if (drag) { const to = targetAt(e.clientY, drag.from); if (to !== drag.to) setDrag({ from: drag.from, to }); } }}
                onPointerUp={() => { if (drag) { moveTo(drag.from, drag.to); setDrag(null); } }}
                onPointerCancel={() => setDrag(null)}
                className="flex min-h-11 w-8 shrink-0 cursor-grab touch-none select-none items-center justify-center rounded-lg text-lg text-muted hover:bg-overlay/[.05] active:cursor-grabbing"
              >⠿</span>
            )}
            <span aria-hidden="true" className="w-6 text-center font-mono text-muted">{i + 1}</span>
            <span
              id={`ord-${task.id}-${i}`}
              tabIndex={disabled ? -1 : 0}
              onKeyDown={(e) => { if (e.altKey && e.key === 'ArrowUp') { e.preventDefault(); move(i, -1); } if (e.altKey && e.key === 'ArrowDown') { e.preventDefault(); move(i, 1); } }}
              className="min-w-0 flex-1 break-words text-[15px]"
            >
              {label(id)}
              {feedback && <span className={`ml-2 text-xs font-semibold ${keyOrder[i] === id ? 'text-green' : 'text-rose'}`}>{keyOrder[i] === id ? '✓ in place' : `✗ belongs at ${keyOrder.indexOf(id) + 1}`}</span>}
            </span>
            {!disabled && (
              <span className="flex shrink-0 gap-1">
                <Btn kind="secondary" aria-label={`Move "${label(id)}" up`} disabled={i === 0} onClick={() => move(i, -1)}>↑</Btn>
                <Btn kind="secondary" aria-label={`Move "${label(id)}" down`} disabled={i === order.length - 1} onClick={() => move(i, 1)}>↓</Btn>
              </span>
            )}
          </li>
        ))}
      </ol>
      {feedback && (
        <div className="rounded-xl border border-line p-3 text-sm">
          <p className="font-semibold">Correct order</p>
          <ol className="ml-5 list-decimal">{keyOrder.map((id) => <li key={id}>{label(id)} <span className="text-muted">— {feedback.explanations[id]}</span></li>)}</ol>
        </div>
      )}
    </div>
  );
}

function DiagramView({ d, selected, onToggle, disabled, keyIds }: { d: Diagram; selected: Set<string>; onToggle: (id: string) => void; disabled: boolean; keyIds?: Set<string> }) {
  const W = 130; const H = 56;
  const pos = new Map(d.nodes.map((n) => [n.id, n]));
  return (
    // min-w keeps each 56-unit box at least 44 px tall on phones (diagrams are at most 700 units wide); narrower screens
    // scroll the diagram inside its own box instead of shrinking the hit areas.
    <div className="overflow-x-auto rounded-lg border border-line">
    <svg viewBox={`0 0 ${d.width} ${d.height}`} className="h-auto w-full min-w-[560px] bg-bg2" aria-hidden="true">
      {(d.zones ?? []).map((z) => (
        <g key={z.label}><rect x={z.x} y={z.y} width={z.w} height={z.h} rx={10} className="fill-transparent stroke-line2" strokeDasharray="6 4" /><text x={z.x + 8} y={z.y + 16} className="fill-faint text-[12px]">{z.label}</text></g>
      ))}
      {d.links.map(([a, b]) => { const p = pos.get(a); const q = pos.get(b); return p && q ? <line key={`${a}-${b}`} x1={p.x} y1={p.y} x2={q.x} y2={q.y} className="stroke-line2" strokeWidth={2} /> : null; })}
      {d.nodes.map((n) => {
        const on = selected.has(n.id);
        const isKey = keyIds?.has(n.id);
        return (
          <g key={n.id} onClick={disabled ? undefined : () => onToggle(n.id)} className={disabled ? '' : 'cursor-pointer'}>
            <rect x={n.x - W / 2} y={n.y - H / 2} width={W} height={H} rx={10} className={`${on ? 'fill-teal/20 stroke-teal' : 'fill-panel stroke-line2'}`} strokeWidth={on ? 3 : 1.5} />
            <text x={n.x} y={n.y - 4} textAnchor="middle" className="fill-fg text-[13px] font-semibold">{on ? '● ' : ''}{n.label}</text>
            {n.sub && <text x={n.x} y={n.y + 14} textAnchor="middle" className="fill-muted text-[11px]">{n.sub}</text>}
            {isKey !== undefined && isKey && <text x={n.x + W / 2 - 10} y={n.y - H / 2 + 14} className="fill-green text-[13px]">✓</text>}
          </g>
        );
      })}
    </svg>
    </div>
  );
}

function Hotspots(p: QProps) {
  const sel = new Set(p.answer?.ids ?? []);
  const toggle = (id: string) => {
    const next = new Set(sel);
    if (next.has(id)) next.delete(id); else next.add(id);
    p.onAnswer({ ids: p.task.options.map((o) => o.id).filter((x) => next.has(x)) });
  };
  return (
    <div className="space-y-3">
      {p.task.diagram && <DiagramView d={p.task.diagram} selected={sel} onToggle={toggle} disabled={p.disabled} keyIds={p.feedback ? new Set(p.feedback.key.ids) : undefined} />}
      <p className="text-sm text-muted">Tap a box on the diagram or use the list below.</p>
      <Choices {...p} />
    </div>
  );
}

function TerminalAnswer({ task, answer, onAnswer, disabled, feedback, exhibits }: QProps) {
  const files = (exhibits ?? []).filter((a) => task.exhibitRefs.includes(a.id));
  const ok = !!feedback && normalizeAnswer(answer?.text) === normalizeAnswer(feedback.key.text);
  return (
    <div className="space-y-3">
      {!disabled && <Terminal taskId={task.id} exhibits={files} />}
      <label className="block">
        <span className="mb-1.5 block text-sm text-muted">Your answer ({task.answerHint ?? 'text'})</span>
        <input
          type="text"
          inputMode={task.answerHint === 'a number' ? 'numeric' : 'text'}
          autoComplete="off"
          spellCheck={false}
          maxLength={200}
          value={answer?.text ?? ''}
          disabled={disabled}
          onChange={(e) => onAnswer({ text: e.target.value })}
          className="min-h-11 w-full rounded-lg border border-line2 bg-bg2 px-3 font-mono text-base text-fg"
        />
      </label>
      {feedback && (
        <p className={`text-sm ${ok ? 'text-green' : 'text-rose'}`}>
          {mark(ok)} {ok ? 'Correct' : `Correct answer: ${feedback.key.text ?? ''}`}. <span className="text-muted">{feedback.explanations.answer}</span>
        </p>
      )}
    </div>
  );
}

export function QuestionBody(p: QProps) {
  switch (p.task.type) {
    case 'single':
    case 'multi': return <Choices {...p} />;
    case 'dropdown': return <Dropdowns {...p} />;
    case 'match': return <Matcher {...p} />;
    case 'order': return <Ordering {...p} />;
    case 'hotspot': return <Hotspots {...p} />;
    case 'terminal': return <TerminalAnswer {...p} />;
  }
}
