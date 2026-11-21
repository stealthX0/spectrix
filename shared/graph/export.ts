/**
 * Export renderers for an investigation and the validator for importing one (pure).
 *
 * JSON keeps indicators raw so the file can be imported again. CSV and Markdown are for people and other tools, so every
 * value in them is defanged. An Investigation never holds an e-mail body, raw headers or file bytes, and the validator
 * drops every field that is not part of one, so none can come back in through an import either.
 */
import { defangText } from '../phishing/report';
import type { CheckStatus, Exactness, TrustLevel } from '../phishing/types';
import { edgeConfidence } from './confidence';
import { edgeId, entityId } from './ids';
import { trimSteps } from './merge';
import { reliabilityOf } from './sources';
import { ENTITY_TYPES, GRAPH_LIMITS, RELATIONS } from './types';
import type { AttrValue, Basis, Edge, Entity, EntityType, Evidence, Graph, GraphStep, Investigation, Relation, SeedKind } from './types';

export const EXPORT_NOTE =
  'Indicators in this file are live (not defanged) so that it can be imported back into Spectrix. Do not open or click them; use the CSV or Markdown export to share indicators.';

export function toJson(inv: Investigation): string {
  return JSON.stringify({ note: EXPORT_NOTE, ...inv }, null, 2);
}

/* --------------------------------------------------------------------- CSV */

/** Defanged, guarded against spreadsheet formulas, and quoted per RFC 4180. */
function cell(value: string | number | null): string {
  let s = value === null ? '' : defangText(String(value));
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}
const csv = (rows: (string | number | null)[][]): string => rows.map((r) => r.map(cell).join(',')).join('\r\n') + '\r\n';

export function entitiesCsv(inv: Investigation): string {
  return csv([
    ['id', 'type', 'value', 'label', 'tags', 'firstSeen', 'lastSeen'],
    ...Object.values(inv.graph.entities).map((e) => [e.id, e.type, e.value, e.label, e.tags.join('; '), e.firstSeen, e.lastSeen]),
  ]);
}

/** One row per evidence item. A connection without evidence still gets a row, with the evidence columns empty. */
export function edgesCsv(inv: Investigation): string {
  const rows: (string | number | null)[][] = [['from', 'relation', 'to', 'confidence', 'source', 'basis', 'reliability', 'firstSeen', 'lastSeen', 'detail', 'link']];
  for (const e of Object.values(inv.graph.edges)) {
    const head = [e.from, e.relation, e.to, e.confidence];
    if (e.evidence.length === 0) rows.push([...head, null, null, null, null, null, null, null]);
    for (const ev of e.evidence) rows.push([...head, ev.source, ev.basis, ev.reliability, ev.firstSeen, ev.lastSeen, ev.detail, ev.link]);
  }
  return csv(rows);
}

/* ---------------------------------------------------------------- Markdown */

/** A defanged value on one line, with Markdown and HTML markup escaped so upstream text cannot become a link, image or tag. */
const md = (value: string | number): string => flat(value).replace(/[\\<>[\]|]/g, (c) => `\\${c}`);
/** Defanged and on one line, without escaping (inline code shows backslashes literally). */
const flat = (value: string | number): string => defangText(String(value)).replace(/\s*[\r\n]+\s*/g, ' ');
/** The same, as inline code: nothing inside a code span is rendered as markup. */
const code = (value: string): string => `\`${flat(value).replace(/`/g, "'")}\``;

export function toMarkdown(inv: Investigation): string {
  const entities = Object.values(inv.graph.entities);
  const edges = Object.values(inv.graph.edges);
  const name = (id: string): string => code(inv.graph.entities[id]?.value ?? id);
  const seen = (first: string | null, last: string | null): string =>
    first || last ? `seen ${[first, last].filter((d, i, a): d is string => !!d && a.indexOf(d) === i).map(md).join(' to ')}` : '';

  const out: string[] = [
    `# ${md(inv.title) || 'Investigation'}`,
    '',
    `- Seed: ${md(inv.seed.kind)} ${code(inv.seed.value)}`,
    `- Created: ${md(inv.createdAt)}`,
    `- Updated: ${md(inv.updatedAt)}`,
    `- ${entities.length} ${entities.length === 1 ? 'entity' : 'entities'}, ${edges.length} ${edges.length === 1 ? 'connection' : 'connections'}`,
    '',
    'Indicators are defanged (hxxp, [.], [@]) so they cannot be opened or clicked by accident.',
    '',
    '## Entities',
    '',
  ];
  if (entities.length === 0) out.push('None.');
  for (const e of entities) {
    const extra = [
      e.label !== e.value ? md(e.label) : '',
      e.tags.length ? `tags: ${e.tags.map(md).join(', ')}` : '',
      seen(e.firstSeen, e.lastSeen),
    ].filter(Boolean);
    out.push(`- ${md(e.type)} ${code(e.value)}${extra.length ? ` (${extra.join('; ')})` : ''}`);
  }

  out.push('', '## Connections and evidence', '');
  if (edges.length === 0) out.push('None.');
  for (const e of edges) {
    const link = `${name(e.from)} ${md(e.relation)} ${name(e.to)}`;
    if (e.evidence.length === 0) out.push(`- ${link}: no evidence recorded (confidence ${e.confidence.toFixed(2)})`);
    for (const ev of e.evidence) {
      const facts = [ev.basis, `${ev.reliability} reliability`, seen(ev.firstSeen, ev.lastSeen), `confidence ${e.confidence.toFixed(2)}`].filter(Boolean).map(md).join(', ');
      out.push(`- ${link}: ${md(ev.source)} (${facts})${ev.detail ? `: ${md(ev.detail)}` : ''}${ev.link ? ` (${md(ev.link)})` : ''}`);
    }
  }

  out.push('', '## Sources queried', '');
  if (inv.steps.length === 0) out.push('None.');
  for (const s of inv.steps) {
    const about = s.entityId ? ` for ${name(s.entityId)}` : '';
    const said = [s.result, s.detail].filter((x): x is string => !!x).map(md).join('; ');
    out.push(`- ${md(s.label)}${about}: ${md(s.status.replace(/_/g, ' '))}${said ? ` (${said})` : ''}`);
  }

  if (inv.notes.trim()) out.push('', '## Notes', '', defangText(inv.notes.trim()));
  return out.join('\n') + '\n';
}

/* ------------------------------------------------------------------ import */

const SEED_KINDS: readonly SeedKind[] = ['ip', 'domain', 'url', 'hash', 'email', 'asn', 'message', 'file'];
const BASES: readonly Basis[] = ['observed', 'reported', 'inferred'];
const TRUSTS: readonly TrustLevel[] = ['receiver_reported', 'unverified', 'independently_verified', 'derived'];
const EXACTNESSES: readonly Exactness[] = ['exact', 'related', 'contextual'];
const STATUSES: readonly CheckStatus[] = ['complete', 'failed', 'skipped', 'not_applicable'];

const MAX = { value: 2048, label: 200, title: 200, detail: 500, notes: 5000, attr: 500, attrs: 50, name: 200, date: 40, tags: 50 } as const;
const EPOCH = '1970-01-01T00:00:00.000Z';

const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === 'object' && !Array.isArray(x);
const str = (x: unknown, n: number): string => (typeof x === 'string' ? x.slice(0, n) : '');
const strOrNull = (x: unknown, n: number): string | null => (typeof x === 'string' ? x.slice(0, n) : null);
const oneOf = <T extends string>(x: unknown, allowed: readonly T[]): T | null => (allowed.includes(x as T) ? (x as T) : null);
const whenOrNull = (x: unknown): string | null => (typeof x === 'string' && x.length <= MAX.date && !Number.isNaN(Date.parse(x)) ? x : null);
const when = (x: unknown): string => whenOrNull(x) ?? EPOCH;
/** Own keys that are safe to assign onto a plain object. */
const entries = (x: unknown): [string, unknown][] => (isObj(x) ? Object.entries(x).filter(([k]) => k !== '__proto__') : []);

function parseEntity(raw: unknown): Entity | null {
  if (!isObj(raw)) return null;
  const type = oneOf<EntityType>(raw.type, ENTITY_TYPES);
  const value = str(raw.value, MAX.value);
  if (!type || typeof raw.id !== 'string' || !value || entityId(type, value) !== raw.id) return null;
  const attrs: Record<string, AttrValue> = {};
  for (const [k, v] of entries(raw.attrs).slice(0, MAX.attrs)) {
    if (typeof v === 'string') attrs[k.slice(0, MAX.name)] = v.slice(0, MAX.attr);
    else if (v === null || typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v))) attrs[k.slice(0, MAX.name)] = v;
  }
  const expanded: Record<string, string> = {};
  for (const [k, v] of entries(raw.expanded).slice(0, MAX.attrs)) if (typeof v === 'string') expanded[k.slice(0, MAX.name)] = v.slice(0, MAX.date);
  return {
    id: raw.id, type, value, label: str(raw.label, MAX.label) || value.slice(0, MAX.label), attrs,
    tags: (Array.isArray(raw.tags) ? raw.tags : []).filter((t): t is string => typeof t === 'string').slice(0, MAX.tags).map((t) => t.slice(0, MAX.name)),
    firstSeen: whenOrNull(raw.firstSeen), lastSeen: whenOrNull(raw.lastSeen), expanded,
  };
}

/**
 * Reliability is never read from the file: it is set from the source name, as the app sets it. An `attributed_to` edge is
 * always inferred, whatever the file says.
 */
function parseEvidence(raw: unknown, relation: Relation): Evidence | null {
  if (!isObj(raw)) return null;
  const written = oneOf<Basis>(raw.basis, BASES);
  const basis: Basis | null = written && relation === 'attributed_to' ? 'inferred' : written;
  const source = str(raw.source, MAX.name);
  if (!basis || !source) return null;
  return {
    source, basis,
    reliability: reliabilityOf(source),
    trust: oneOf<TrustLevel>(raw.trust, TRUSTS) ?? 'derived',
    exactness: oneOf<Exactness>(raw.exactness, EXACTNESSES) ?? 'related',
    firstSeen: whenOrNull(raw.firstSeen), lastSeen: whenOrNull(raw.lastSeen), collectedAt: when(raw.collectedAt),
    detail: strOrNull(raw.detail, MAX.detail), link: strOrNull(raw.link, MAX.value),
  };
}

/** Confidence is never read from the file: it is recomputed from the evidence at `now`. */
function parseEdge(raw: unknown, entities: Record<string, Entity>, now: number): Edge | null {
  if (!isObj(raw)) return null;
  const relation = oneOf<Relation>(raw.relation, RELATIONS);
  // Own keys only: "constructor" or "__proto__" must not pass as an endpoint.
  if (!relation || typeof raw.from !== 'string' || typeof raw.to !== 'string' || !Object.hasOwn(entities, raw.from) || !Object.hasOwn(entities, raw.to)) return null;
  const evidence = (Array.isArray(raw.evidence) ? raw.evidence : []).map((ev) => parseEvidence(ev, relation)).filter((ev): ev is Evidence => ev !== null).slice(0, GRAPH_LIMITS.maxEvidencePerEdge);
  const edge: Edge = { id: edgeId(raw.from, relation, raw.to), from: raw.from, to: raw.to, relation, evidence, confidence: 0 };
  edge.confidence = edgeConfidence(edge, now);
  return edge;
}

function parseStep(raw: unknown): GraphStep | null {
  if (!isObj(raw)) return null;
  return {
    id: str(raw.id, MAX.value), label: str(raw.label, MAX.label), source: str(raw.source, MAX.name),
    status: oneOf<CheckStatus>(raw.status, STATUSES) ?? 'skipped',
    result: strOrNull(raw.result, MAX.detail), detail: strOrNull(raw.detail, MAX.detail), entityId: strOrNull(raw.entityId, MAX.value), at: when(raw.at),
  };
}

/**
 * Rebuilds an Investigation from untrusted, already-parsed JSON (an imported file, a stored record). Every object is
 * rebuilt field by field, so unknown fields are dropped at every level, strings are clipped, and entities or connections
 * that do not hold together are left out. Returns null when the input is not an investigation or is too large.
 * Reliability and confidence are recomputed rather than trusted; `now` (epoch ms) dates the confidence and defaults to the
 * file's own `updatedAt`, since this module takes no clock.
 */
export function parseStoredGraph(raw: unknown, now?: number): Investigation | null {
  if (!isObj(raw) || raw.schemaVersion !== 1 || typeof raw.id !== 'string' || !raw.id || !isObj(raw.graph)) return null;
  const kind = isObj(raw.seed) ? oneOf<SeedKind>(raw.seed.kind, SEED_KINDS) : null;
  if (!isObj(raw.seed) || !kind) return null;
  const rawEntities = isObj(raw.graph.entities) ? Object.values(raw.graph.entities) : [];
  const rawEdges = isObj(raw.graph.edges) ? Object.values(raw.graph.edges) : [];
  if (rawEntities.length > GRAPH_LIMITS.maxEntities || rawEdges.length > GRAPH_LIMITS.maxEdges) return null;

  const updatedAt = when(raw.updatedAt);
  const at = now ?? Date.parse(updatedAt);
  const graph: Graph = { entities: {}, edges: {} };
  for (const item of rawEntities) {
    const e = parseEntity(item);
    if (e) graph.entities[e.id] = e;
  }
  for (const item of rawEdges) {
    const e = parseEdge(item, graph.entities, at);
    if (e) graph.edges[e.id] = e;
  }
  return {
    schemaVersion: 1, id: raw.id.slice(0, MAX.name), title: str(raw.title, MAX.title), seed: { kind, value: str(raw.seed.value, MAX.value) },
    createdAt: when(raw.createdAt), updatedAt, graph,
    steps: trimSteps((Array.isArray(raw.steps) ? raw.steps : []).slice(0, GRAPH_LIMITS.maxSteps * 2).map(parseStep).filter((s): s is GraphStep => s !== null)),
    notes: str(raw.notes, MAX.notes),
  };
}
