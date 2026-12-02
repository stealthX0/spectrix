import { useEffect, useRef, useState, type MutableRefObject } from 'react';
import cytoscape from 'cytoscape';
import { cssColor, useTheme } from '../../lib/theme';
import { confidenceLevel } from '../../../shared/graph/confidence';
import type { Bundle } from '../../../shared/graph/query';
import type { Edge, Entity, EntityType, Graph } from '../../../shared/graph/types';

/**
 * Colour says which family an entity belongs to; shape and glyph say which type it is. Eleven types cannot each have a
 * hue that stays distinguishable (also for colour-blind readers) on this surface, three families can.
 */
export const FAMILY = {
  // Dark enough for white glyphs and legend labels (at least 4.5:1), and readable on both the light and dark canvas.
  infrastructure: { label: 'Infrastructure', color: '#2f6fc4' },
  artifact: { label: 'Artifact', color: '#13805a' },
  threat: { label: 'Threat', color: '#b8461a' },
} as const;
type Family = keyof typeof FAMILY;

export const TYPE_STYLE: Record<EntityType, { label: string; family: Family; shape: string; glyph: string }> = {
  ip: { label: 'IP', family: 'infrastructure', shape: 'ellipse', glyph: 'IP' },
  domain: { label: 'Domain', family: 'infrastructure', shape: 'round-rectangle', glyph: 'D' },
  asn: { label: 'ASN', family: 'infrastructure', shape: 'hexagon', glyph: 'AS' },
  cert: { label: 'Certificate', family: 'infrastructure', shape: 'round-tag', glyph: 'C' },
  url: { label: 'URL', family: 'artifact', shape: 'round-rectangle', glyph: '//' },
  hash: { label: 'File hash', family: 'artifact', shape: 'ellipse', glyph: '#' },
  email: { label: 'E-mail', family: 'artifact', shape: 'round-diamond', glyph: '@' },
  message: { label: 'Message', family: 'artifact', shape: 'round-hexagon', glyph: 'M' },
  malware: { label: 'Malware family', family: 'threat', shape: 'round-triangle', glyph: '!' },
  actor: { label: 'Actor', family: 'threat', shape: 'round-pentagon', glyph: 'A' },
  campaign: { label: 'Campaign', family: 'threat', shape: 'round-octagon', glyph: 'Ca' },
};

const SHARED = '#f5b84a';
/** Canvas colours from the current theme (cytoscape needs literal colours, so they are read when the style is built). */
const themeColors = () => ({ INK: cssColor('fg', '#d8e2f6'), MUTED: cssColor('muted', '#8193b8'), SURFACE: cssColor('bg2', '#0b1325'), ACCENT: cssColor('teal', '#2dd4bf'), BUNDLE: cssColor('line2', '#26375a') });

const glyphUri = (glyph: string) =>
  `data:image/svg+xml;utf8,${encodeURIComponent(`<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32"><text x="16" y="21" text-anchor="middle" font-family="system-ui,sans-serif" font-size="${glyph.length > 1 ? 12 : 15}" font-weight="700" fill="#ffffff">${glyph}</text></svg>`)}`;

const graphStyle = () => { const { INK, MUTED, SURFACE, ACCENT, BUNDLE } = themeColors(); return [
  {
    selector: 'node',
    style: {
      width: 30, height: 30, shape: 'data(shape)', 'background-color': 'data(color)', 'background-image': 'data(glyph)', 'background-fit': 'contain',
      'border-width': 2, 'border-color': SURFACE,
      label: 'data(label)', color: INK, 'font-size': 10, 'text-valign': 'bottom', 'text-margin-y': 4, 'text-wrap': 'ellipsis', 'text-max-width': 110,
      'text-background-color': SURFACE, 'text-background-opacity': 0.7, 'text-background-padding': 2,
    },
  },
  {
    selector: 'node.bundle',
    style: { shape: 'round-rectangle', width: 34, height: 22, 'background-color': BUNDLE, 'background-image': 'none', 'border-style': 'dashed', 'border-color': MUTED, 'border-width': 1, 'text-valign': 'center', 'text-margin-y': 0, 'text-background-opacity': 0, color: INK, 'font-weight': 700 },
  },
  // A halo marks an indicator that another saved investigation also contains.
  { selector: 'node.shared', style: { 'underlay-color': SHARED, 'underlay-opacity': 0.45, 'underlay-padding': 6, 'underlay-shape': 'ellipse' } },
  { selector: 'node:selected, node.picked', style: { 'border-color': ACCENT, 'border-width': 3 } },
  {
    selector: 'edge',
    style: { width: 1.5, 'line-color': MUTED, 'target-arrow-color': MUTED, 'target-arrow-shape': 'triangle', 'arrow-scale': 0.8, 'curve-style': 'bezier', 'line-style': 'data(line)', opacity: 'data(opacity)' },
  },
  { selector: 'edge.bundle', style: { 'line-style': 'dotted', 'target-arrow-shape': 'none', opacity: 0.5 } },
  { selector: 'edge.path', style: { 'line-color': ACCENT, 'target-arrow-color': ACCENT, width: 3, opacity: 1 } },
] as unknown as cytoscape.StylesheetJson; };

const nodeData = (e: Entity) => {
  const t = TYPE_STYLE[e.type];
  return { id: e.id, label: e.label, shape: t.shape, color: FAMILY[t.family].color, glyph: glyphUri(t.glyph) };
};
const edgeData = (e: Edge) => ({
  id: e.id, source: e.from, target: e.to,
  // Solid for observed or reported connections, dashed when every piece of evidence is an inference.
  line: e.evidence.length > 0 && e.evidence.every((ev) => ev.basis === 'inferred') ? 'dashed' : 'solid',
  opacity: 0.3 + 0.7 * e.confidence,
});

/** Fits the whole graph in view without blowing a handful of nodes up to fill the canvas. */
function frame(cy: cytoscape.Core) {
  cy.fit(undefined, 40);
  if (cy.zoom() > 1.1) {
    cy.zoom(1.1);
    cy.center();
  }
}
/** True when part of the graph lies outside what is currently visible. */
function overflows(cy: cytoscape.Core): boolean {
  const box = cy.elements().boundingBox();
  const view = cy.extent();
  return box.x1 < view.x1 || box.y1 < view.y1 || box.x2 > view.x2 || box.y2 > view.y2;
}

/** Compact force layout: labels may overlap a little, which reads better than a graph shrunk until nothing is legible. */
const COSE = { name: 'cose', animate: false, fit: false, nodeDimensionsIncludeLabels: false, idealEdgeLength: () => 70, nodeRepulsion: () => 9000, nodeOverlap: 16, gravity: 1.2, componentSpacing: 60 };

interface Tip { x: number; y: number; title: string; lines: string[] }

export function GraphCanvas({
  graph, bundles, selected, pathEdgeIds, shared, pngRef, onSelect, onOpenBundle,
}: {
  graph: Graph;
  bundles: Bundle[];
  selected: string[];
  pathEdgeIds: string[];
  /** entity id → other saved investigations that contain it. Those nodes get a halo. */
  shared: Record<string, string[]>;
  /** Filled with a function that renders the whole graph as drawn to a PNG; it resolves to null when that fails. */
  pngRef?: MutableRefObject<(() => Promise<Blob | null>) | null>;
  /** `additive` is true for a shift, ctrl or cmd click. A null id clears the selection. */
  onSelect: (id: string | null, additive: boolean) => void;
  onOpenBundle: (id: string) => void;
}) {
  const host = useRef<HTMLDivElement>(null);
  const cyRef = useRef<cytoscape.Core | null>(null);
  const theme = useTheme();
  // Restyle the canvas when the theme changes (its colours are literal values read from the theme variables).
  useEffect(() => { cyRef.current?.style(graphStyle()); }, [theme]);
  const [tip, setTip] = useState<Tip | null>(null);
  // The handlers are registered once; these refs let them see the latest props.
  const latest = useRef({ graph, bundles, shared, onSelect, onOpenBundle });
  latest.current = { graph, bundles, shared, onSelect, onOpenBundle };

  useEffect(() => {
    if (!host.current) return;
    const cy = cytoscape({ container: host.current, style: graphStyle(), minZoom: 0.2, maxZoom: 3, selectionType: 'additive', boxSelectionEnabled: false, autounselectify: true });
    cyRef.current = cy;
    cy.on('tap', (ev) => {
      const additive = !!(ev.originalEvent && ((ev.originalEvent as MouseEvent).shiftKey || (ev.originalEvent as MouseEvent).ctrlKey || (ev.originalEvent as MouseEvent).metaKey));
      if (ev.target === cy) latest.current.onSelect(null, false);
      else if (ev.target.isNode()) {
        if (ev.target.hasClass('bundle')) latest.current.onOpenBundle(ev.target.id());
        else latest.current.onSelect(ev.target.id(), additive);
      }
    });
    cy.on('mouseover', 'node, edge', (ev) => {
      const el = ev.target;
      const { graph: g, bundles: bs, shared: sh } = latest.current;
      const at = ev.renderedPosition ?? { x: 0, y: 0 };
      let next: Tip | null = null;
      if (el.isNode()) {
        const entity = g.entities[el.id()];
        const b = bs.find((x) => x.id === el.id());
        const also = entity ? sh[entity.id]?.length ?? 0 : 0;
        if (entity) next = { ...at, title: entity.label, lines: [TYPE_STYLE[entity.type].label, ...(entity.tags.length ? [entity.tags.slice(0, 4).join(', ')] : []), ...(also ? [`Also in ${also} other saved ${also === 1 ? 'investigation' : 'investigations'}`] : [])] };
        else if (b) next = { ...at, title: `${b.count} more`, lines: [`${b.relation.replace(/_/g, ' ')} connections with the least confidence are folded here.`, 'Click to show them.'] };
      } else {
        const edge = g.edges[el.id()];
        if (edge) next = { ...at, title: edge.relation.replace(/_/g, ' '), lines: [`Confidence ${edge.confidence.toFixed(2)} (${confidenceLevel(edge.confidence)})`, [...new Set(edge.evidence.map((x) => x.source))].join(', ')] };
      }
      setTip(next);
      if (host.current) host.current.style.cursor = el.isNode() ? 'pointer' : 'default';
    });
    cy.on('mouseout', 'node, edge', () => {
      setTip(null);
      if (host.current) host.current.style.cursor = 'default';
    });
    cy.on('pan zoom drag', () => setTip(null));
    if (pngRef) {
      pngRef.current = async () => {
        if (cy.elements().empty()) return null;
        try {
          return await cy.png({ output: 'blob-promise', bg: themeColors().SURFACE, full: true, scale: 2, maxWidth: 4000, maxHeight: 4000 });
        } catch {
          return null;
        }
      };
    }
    return () => {
      if (pngRef) pngRef.current = null;
      cyRef.current = null;
      cy.destroy();
    };
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // Bring the canvas in line with the graph, and lay out only what is new.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    const wantNodes = new Map<string, cytoscape.ElementDefinition>();
    const wantEdges = new Map<string, cytoscape.ElementDefinition>();
    for (const e of Object.values(graph.entities)) wantNodes.set(e.id, { group: 'nodes', data: nodeData(e) });
    for (const e of Object.values(graph.edges)) if (Object.hasOwn(graph.entities, e.from) && Object.hasOwn(graph.entities, e.to)) wantEdges.set(e.id, { group: 'edges', data: edgeData(e) });
    for (const b of bundles) {
      if (!Object.hasOwn(graph.entities, b.hub)) continue;
      wantNodes.set(b.id, { group: 'nodes', data: { id: b.id, label: `+${b.count}` }, classes: 'bundle' });
      wantEdges.set(`${b.id}|edge`, { group: 'edges', data: { id: `${b.id}|edge`, source: b.hub, target: b.id, line: 'dotted', opacity: 0.5 }, classes: 'bundle' });
    }

    const hadNodes = cy.nodes().length > 0;
    let added = cy.collection();
    cy.batch(() => {
      cy.elements().forEach((el) => {
        const want = (el.isNode() ? wantNodes : wantEdges).get(el.id());
        if (!want) el.remove();
        else el.data(want.data);
      });
      const anchorOf = (id: string): cytoscape.Position | null => {
        for (const e of wantEdges.values()) {
          const other = e.data.source === id ? e.data.target : e.data.target === id ? e.data.source : null;
          const node = other ? cy.getElementById(other as string) : null;
          if (node && node.nonempty() && !added.contains(node)) return node.position();
        }
        return null;
      };
      for (const [id, def] of wantNodes) {
        if (cy.getElementById(id).nonempty()) continue;
        const anchor = anchorOf(id);
        const angle = Math.random() * 2 * Math.PI;
        const radius = 70 + Math.random() * 50;
        const centre = anchor ?? { x: cy.width() / 2 / cy.zoom() - cy.pan().x / cy.zoom(), y: cy.height() / 2 / cy.zoom() - cy.pan().y / cy.zoom() };
        added = added.union(cy.add({ ...def, position: { x: centre.x + radius * Math.cos(angle), y: centre.y + radius * Math.sin(angle) } }));
      }
      for (const [id, def] of wantEdges) if (cy.getElementById(id).empty()) cy.add(def);
    });
    if (added.empty()) return;

    if (!hadNodes) {
      cy.layout({ ...COSE, boundingBox: { x1: 0, y1: 0, w: cy.width(), h: cy.height() } } as unknown as cytoscape.LayoutOptions).run();
      frame(cy);
      return;
    }
    // Only the new nodes and their direct neighbours take part; the neighbours are locked so the picture the analyst knows stays put.
    const fixed = added.neighborhood('node').difference(added);
    const part = added.union(fixed).union(added.connectedEdges());
    const box = part.boundingBox();
    const grow = 40 + Math.sqrt(added.length) * 30;
    fixed.lock();
    const layout = cy.layout({
      ...COSE, randomize: false, eles: part,
      boundingBox: { x1: box.x1 - grow, y1: box.y1 - grow, x2: box.x2 + grow, y2: box.y2 + grow },
    } as unknown as cytoscape.LayoutOptions);
    layout.one('layoutstop', () => fixed.unlock());
    layout.run();
    // New nodes that landed off-screen would look like nothing happened; a view that is still zoomed far out is re-framed too.
    if (overflows(cy) || cy.zoom() < 0.6) frame(cy);
  }, [graph, bundles]);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.batch(() => {
      cy.nodes().removeClass('picked');
      for (const id of selected) cy.getElementById(id).addClass('picked');
      cy.edges().removeClass('path');
      for (const id of pathEdgeIds) cy.getElementById(id).addClass('path');
      cy.nodes().removeClass('shared');
      for (const id of Object.keys(shared)) cy.getElementById(id).addClass('shared');
    });
  }, [selected, pathEdgeIds, graph, bundles, shared]);

  const present = [...new Set(Object.values(graph.entities).map((e) => e.type))];

  return (
    <div>
      <div className="relative">
        <div ref={host} role="img" aria-label="Investigation graph. The same entities and connections are listed in the tables below." className="h-[600px] w-full rounded-xl border border-line bg-bg2" />
        <button type="button" onClick={() => cyRef.current && frame(cyRef.current)} className="absolute right-2 top-2 rounded-md border border-line2 bg-panel/90 px-2 py-1 text-[11px] text-muted hover:text-fg">Fit</button>
        {tip && (
          <div className="pointer-events-none absolute z-10 max-w-64 rounded-lg border border-line2 bg-panel px-2.5 py-1.5 text-xs shadow-lg" style={{ left: Math.max(4, tip.x + 12), top: Math.max(4, tip.y + 12) }}>
            <p className="break-all font-medium text-fg">{tip.title}</p>
            {tip.lines.filter(Boolean).map((l) => <p key={l} className="text-muted">{l}</p>)}
          </div>
        )}
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[11px] text-muted">
        {present.map((t) => (
          <span key={t} className="inline-flex items-center gap-1.5">
            <span className="grid h-4 min-w-4 place-items-center rounded px-0.5 text-[9px] font-bold text-white" style={{ background: FAMILY[TYPE_STYLE[t].family].color }}>{TYPE_STYLE[t].glyph}</span>
            {TYPE_STYLE[t].label}
          </span>
        ))}
        {Object.keys(shared).some((id) => graph.entities[id]) && <span className="inline-flex items-center gap-1.5"><span className="h-3 w-3 rounded-full" style={{ background: SHARED, opacity: 0.6 }} /> also in another saved investigation</span>}
        <span className="inline-flex items-center gap-1.5"><span className="w-6 border-t-2 border-muted" /> observed or reported</span>
        <span className="inline-flex items-center gap-1.5"><span className="w-6 border-t-2 border-dashed border-muted" /> inferred</span>
        <span>Fainter lines mean lower confidence. Shift-click a second node to see why two are connected.</span>
      </div>
    </div>
  );
}
