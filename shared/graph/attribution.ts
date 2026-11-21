/**
 * Actors and campaigns (pure). Two rules keep a name from becoming a node too easily:
 *  - a malware family that ATT&CK lists for a group links to that group, as an inference about the family only;
 *  - a source's claim that "this indicator belongs to X" becomes a node only when two distinct sources make it; until then
 *    it is a tag. Today only OTX pulses emit claims, so in practice every claim stays a tag (the gate fails safe).
 */
import { makeEdge, makeEntity, makeEvidence } from './ids';
import { reliabilityOf, SRC } from './sources';
import type { AttributionClaim, Edge, Entity, Graph, GraphDelta } from './types';

/** `src/data/attack-groups.json`, written by `scripts/extract-attack.mjs`. Passed in: `shared/` never imports the file. */
export interface AttackData {
  groups: { id: string; name: string; aliases: string[] }[];
  software: { name: string; aliases: string[]; groupIds: string[] }[];
}

export const FAMILY_DETAIL = 'family is used by this group; this does not attribute the sample';
/**
 * Sources whose claims are read back from tags. A tag is plain text that also arrives from upstream tag lists and imported
 * files, so a tag naming any other source is not counted as a corroborating claim.
 */
const CLAIM_TAG_SOURCES: ReadonlySet<string> = new Set([SRC.otxPulse, SRC.threatfox]);

const fold = (s: string): string => s.toLowerCase().replace(/\s+/g, ' ').trim();

/** The tag an uncorroborated claim is kept as. */
export function claimTag(claim: Pick<AttributionClaim, 'kind' | 'name' | 'source'>): string {
  return `${claim.kind}?:${claim.name} (${claim.source})`;
}

/** Reads a claim back from a tag written by `claimTag`; null for any other tag. */
export function parseClaimTag(tag: string): Pick<AttributionClaim, 'kind' | 'name' | 'source'> | null {
  const m = tag.match(/^(actor|campaign)\?:(.+) \(([^()]+)\)$/);
  return m ? { kind: m[1] as AttributionClaim['kind'], name: m[2], source: m[3] } : null;
}

/** When the delta was collected: its steps and evidence carry the time, since this function takes no clock. */
function collectedAtOf(delta: GraphDelta): string {
  return delta.steps[0]?.at ?? delta.edges.find((e) => e.evidence.length > 0)?.evidence[0].collectedAt ?? new Date(0).toISOString();
}

export function applyAttribution(graph: Graph, delta: GraphDelta, attack: AttackData): GraphDelta {
  const { claims = [], ...rest } = delta;
  const entities = new Map<string, Entity>();
  for (const e of rest.entities) if (!entities.has(e.id)) entities.set(e.id, e);
  const edges = new Map<string, Edge>(rest.edges.map((e) => [e.id, e]));
  const collectedAt = collectedAtOf(delta);

  const put = (e: Entity | null): string | null => {
    if (!e) return null;
    if (!entities.has(e.id)) entities.set(e.id, e);
    return e.id;
  };
  const infer = (from: string, to: string, source: string, detail: string, link: string | null): void => {
    const edge = makeEdge(from, 'attributed_to', to, []);
    const old = edges.get(edge.id)?.evidence ?? [];
    if (old.some((ev) => ev.source === source && ev.basis === 'inferred')) return;
    edge.evidence = [...old, makeEvidence({ source, basis: 'inferred', reliability: reliabilityOf(source), collectedAt, detail, link })];
    edges.set(edge.id, edge);
  };

  /* 1. Malware families that ATT&CK lists for a group. */
  const families = rest.entities.filter((e) => e.type === 'malware');
  if (families.length > 0) {
    const groups = new Map(attack.groups.map((g) => [g.id, g]));
    const groupIdsByName = new Map<string, Set<string>>();
    for (const s of attack.software) {
      for (const name of [s.name, ...s.aliases]) {
        const key = fold(name);
        const ids = groupIdsByName.get(key) ?? new Set<string>();
        for (const id of s.groupIds) ids.add(id);
        groupIdsByName.set(key, ids);
      }
    }
    for (const family of families) {
      for (const groupId of groupIdsByName.get(fold(family.value)) ?? []) {
        const group = groups.get(groupId);
        if (!group) continue;
        const actor = put(makeEntity('actor', group.name, { label: group.name, attrs: { attackId: group.id, aliases: group.aliases.length ? group.aliases.join(', ') : null } }));
        if (actor) infer(family.id, actor, SRC.attack, FAMILY_DETAIL, /^G\d{4}$/.test(group.id) ? `https://attack.mitre.org/groups/${group.id}/` : null);
      }
    }
  }

  /* 2. Claims: a node when corroborated, a tag on the subject otherwise. */
  interface Tally { kind: AttributionClaim['kind']; name: string; subjectId: string; sources: Set<string>; fresh: AttributionClaim[] }
  const tallies = new Map<string, Tally>();
  for (const claim of claims) {
    const name = claim.name.replace(/\s+/g, ' ').trim();
    const target = makeEntity(claim.kind, name);
    const subject = entities.get(claim.subjectId) ?? graph.entities[claim.subjectId];
    if (!target || !subject || !claim.source) continue;
    const key = `${claim.subjectId}\n${target.id}`;
    let tally = tallies.get(key);
    if (!tally) {
      tally = { kind: claim.kind, name, subjectId: claim.subjectId, sources: new Set(), fresh: [] };
      // Claims from earlier deltas were kept as tags on the subject.
      for (const tag of graph.entities[claim.subjectId]?.tags ?? []) {
        const earlier = parseClaimTag(tag);
        if (!earlier || !CLAIM_TAG_SOURCES.has(earlier.source)) continue;
        if (earlier.kind === claim.kind && makeEntity(earlier.kind, earlier.name)?.id === target.id) tally.sources.add(earlier.source);
      }
      tallies.set(key, tally);
    }
    if (!tally.fresh.some((c) => c.source === claim.source)) tally.fresh.push({ ...claim, name });
    tally.sources.add(claim.source);
  }

  for (const tally of tallies.values()) {
    if (tally.sources.size >= 2) {
      const node = put(makeEntity(tally.kind, tally.name, { label: tally.name }));
      if (!node) continue;
      // The subject must be in the delta for the edge to merge, even when it only exists in the graph so far.
      const known = graph.entities[tally.subjectId];
      if (!entities.has(tally.subjectId) && known) entities.set(known.id, { ...known, attrs: {}, tags: [], expanded: {} });
      for (const source of tally.sources) {
        const confidence = tally.fresh.find((c) => c.source === source)?.confidence ?? null;
        const detail = `${source} names this ${tally.kind}${confidence !== null ? ` (confidence ${confidence}%)` : ''}; a claim, not an observation`;
        infer(tally.subjectId, node, source, detail, null);
      }
      continue;
    }
    const tags = tally.fresh.map(claimTag);
    const inDelta = entities.get(tally.subjectId);
    const base = inDelta ?? { ...graph.entities[tally.subjectId], attrs: {}, tags: [], expanded: {} };
    entities.set(tally.subjectId, { ...base, tags: [...new Set([...base.tags, ...tags])] });
  }

  return { ...rest, entities: [...entities.values()], edges: [...edges.values()] };
}
