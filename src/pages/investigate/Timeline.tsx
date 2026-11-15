import { useMemo, useRef, useState, type PointerEvent } from 'react';
import { timelineEvents, type GraphFilter } from '../../../shared/graph/query';
import type { Graph } from '../../../shared/graph/types';

const W = 1000;
const H = 56;
const PAD = 12;
const AXIS = 38;
const day = (t: number) => new Date(t).toISOString().slice(0, 10);

/**
 * A strip of every dated piece of evidence in the graph. Dragging across it sets the "seen from / to" range of the
 * filter, so the canvas and the tables narrow to connections seen in that period. It shows the whole graph, not the
 * filtered one, so the range can be widened again.
 */
export function Timeline({ graph, filter, onChange }: { graph: Graph; filter: GraphFilter; onChange: (f: GraphFilter) => void }) {
  const events = useMemo(() => timelineEvents(graph).map((e) => ({ ...e, t: Date.parse(e.at) })), [graph]);
  const svg = useRef<SVGSVGElement>(null);
  /** The range being dragged, in viewBox x units. */
  const [drag, setDrag] = useState<{ a: number; b: number } | null>(null);

  if (events.length === 0) return <p className="text-sm text-faint">No connection carries a first-seen or last-seen date yet.</p>;

  const min = events[0].t;
  const max = events[events.length - 1].t;
  const span = Math.max(max - min, 1);
  const x = (t: number) => (max === min ? W / 2 : PAD + ((t - min) / span) * (W - 2 * PAD));
  const timeAt = (px: number) => (max === min ? min : min + ((Math.min(W - PAD, Math.max(PAD, px)) - PAD) / (W - 2 * PAD)) * span);
  const pointerX = (e: PointerEvent<SVGSVGElement>) => {
    const box = svg.current!.getBoundingClientRect();
    return box.width > 0 ? ((e.clientX - box.left) / box.width) * W : 0;
  };

  const down = (e: PointerEvent<SVGSVGElement>) => {
    e.currentTarget.setPointerCapture?.(e.pointerId);
    const px = pointerX(e);
    setDrag({ a: px, b: px });
  };
  const move = (e: PointerEvent<SVGSVGElement>) => { if (drag) setDrag({ a: drag.a, b: pointerX(e) }); };
  const up = () => {
    if (!drag) return;
    setDrag(null);
    if (Math.abs(drag.a - drag.b) < 4) return; // a click, not a drag
    const from = new Date(timeAt(Math.min(drag.a, drag.b))).toISOString();
    const to = new Date(timeAt(Math.max(drag.a, drag.b))).toISOString();
    onChange({ ...filter, from, to });
  };

  const fromT = filter.from ? Date.parse(filter.from) : NaN;
  const toT = filter.to ? Date.parse(filter.to) : NaN;
  const ranged = !Number.isNaN(fromT) || !Number.isNaN(toT);
  const selA = drag ? Math.min(drag.a, drag.b) : ranged ? x(Math.max(min, Number.isNaN(fromT) ? min : fromT)) : null;
  const selB = drag ? Math.max(drag.a, drag.b) : ranged ? x(Math.min(max, Number.isNaN(toT) ? max : toT)) : null;

  return (
    <div>
      <svg
        ref={svg}
        viewBox={`0 0 ${W} ${H}`}
        preserveAspectRatio="none"
        role="img"
        aria-label={`Timeline of ${events.length} dated observations from ${day(min)} to ${day(max)}. Drag to filter by date.`}
        className="h-14 w-full cursor-crosshair touch-none select-none rounded-lg border border-line2 bg-bg2"
        onPointerDown={down}
        onPointerMove={move}
        onPointerUp={up}
        onPointerCancel={() => setDrag(null)}
      >
        {selA !== null && selB !== null && selB >= selA && <rect x={selA} y={0} width={Math.max(selB - selA, 2)} height={H} className="fill-teal/15" />}
        <line x1={PAD} y1={AXIS} x2={W - PAD} y2={AXIS} className="stroke-line2" strokeWidth={1} vectorEffect="non-scaling-stroke" />
        {events.map((e, i) => (
          <line
            key={i}
            x1={x(e.t)}
            x2={x(e.t)}
            y1={e.kind === 'firstSeen' ? 8 : 20}
            y2={AXIS}
            className={e.kind === 'firstSeen' ? 'stroke-teal' : 'stroke-amber'}
            strokeWidth={2}
            strokeOpacity={0.75}
            vectorEffect="non-scaling-stroke"
          >
            <title>{`${e.kind === 'firstSeen' ? 'First seen' : 'Last seen'} ${e.at} (${e.source})`}</title>
          </line>
        ))}
      </svg>
      <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-faint">
        <span className="font-mono">{day(min)}</span>
        <span><span className="text-teal">▮</span> first seen</span>
        <span><span className="text-amber">▮</span> last seen</span>
        <span>Drag across the strip to show only connections seen in that period.</span>
        {ranged && <button type="button" className="text-muted underline hover:text-fg" onClick={() => onChange({ ...filter, from: undefined, to: undefined })}>Clear date range</button>}
        <span className="ml-auto font-mono">{day(max)}</span>
      </div>
    </div>
  );
}
