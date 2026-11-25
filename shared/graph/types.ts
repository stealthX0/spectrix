/** Investigation graph data model (pure, shared by the browser app and the Worker). */
import type { CheckStatus, Exactness, Reliability, TrustLevel } from '../phishing/types';

export type EntityType = 'ip' | 'domain' | 'url' | 'hash' | 'email' | 'cert' | 'asn' | 'malware' | 'actor' | 'campaign' | 'message';
export const ENTITY_TYPES: readonly EntityType[] = ['ip', 'domain', 'url', 'hash', 'email', 'cert', 'asn', 'malware', 'actor', 'campaign', 'message'];

export type Basis = 'observed' | 'reported' | 'inferred';

export type Relation =
  | 'resolves_to' | 'ptr' | 'announced_by' | 'subdomain_of' | 'alias_of' | 'hosted_on' | 'redirects_to' | 'delivers'
  | 'cert_covers' | 'nameserver' | 'mail_server' | 'address_at' | 'sent_from' | 'contains_link' | 'has_attachment'
  | 'communicates_with' | 'member_of_family' | 'attributed_to'
  /** Rendered-page capture: the browser requested a resource from the host (observed). */
  | 'loads_from'
  /** Rendered-page capture: the page names the target (form action, frame, meta refresh); not a request, not attribution. */
  | 'references'
  /** Rendered-page capture: the page, its favicon or one of its scripts has this SHA-256 (observed). */
  | 'has_hash'
  /** File content analysis: this file (child) was found inside that file (parent) (observed). */
  | 'contained_in';
export const RELATIONS: readonly Relation[] = [
  'resolves_to', 'ptr', 'announced_by', 'subdomain_of', 'alias_of', 'hosted_on', 'redirects_to', 'delivers',
  'cert_covers', 'nameserver', 'mail_server', 'address_at', 'sent_from', 'contains_link', 'has_attachment',
  'communicates_with', 'member_of_family', 'attributed_to', 'loads_from', 'references', 'has_hash', 'contained_in',
];

export type AttrValue = string | number | boolean | null;

export interface Entity {
  id: string;
  type: EntityType;
  /** Canonical value: the id without its `type:` prefix. */
  value: string;
  label: string;
  attrs: Record<string, AttrValue>;
  tags: string[];
  /** ISO 8601 */
  firstSeen: string | null;
  lastSeen: string | null;
  /** sourceId → ISO time of the last successful expand */
  expanded: Record<string, string>;
}

export interface Evidence {
  /** One of the SRC strings in shared/graph/sources.ts */
  source: string;
  basis: Basis;
  reliability: Reliability;
  trust: TrustLevel;
  exactness: Exactness;
  firstSeen: string | null;
  lastSeen: string | null;
  collectedAt: string;
  detail: string | null;
  link: string | null;
}

export interface Edge {
  id: string;
  from: string;
  to: string;
  relation: Relation;
  evidence: Evidence[];
  /** 0–1 */
  confidence: number;
}

export interface GraphStep {
  id: string;
  label: string;
  source: string;
  status: CheckStatus;
  result: string | null;
  detail: string | null;
  entityId: string | null;
  at: string;
}

export interface AttributionClaim { kind: 'actor' | 'campaign'; name: string; source: string; subjectId: string; confidence: number | null }

export interface GraphDelta { entities: Entity[]; edges: Edge[]; steps: GraphStep[]; claims?: AttributionClaim[] }

export interface Graph { entities: Record<string, Entity>; edges: Record<string, Edge> }

export type SeedKind = 'ip' | 'domain' | 'url' | 'hash' | 'email' | 'asn' | 'message' | 'file';

export interface Investigation {
  schemaVersion: 1;
  id: string;
  title: string;
  /** For a `message` seed, `value` is the message entity's digest, never the pasted text. */
  seed: { kind: SeedKind; value: string };
  createdAt: string;
  updatedAt: string;
  graph: Graph;
  steps: GraphStep[];
  notes: string;
}

export type NormalizerKey = 'ip' | 'dns' | 'whois' | 'ssl' | 'url' | 'file' | 'email' | 'phishing' | 'pivot' | 'capture';

export interface NormalizeCtx { collectedAt: string }

export const GRAPH_LIMITS = { maxEntities: 2000, maxEdges: 10000, maxEvidencePerEdge: 20, bundleThreshold: 25, maxSteps: 500 } as const;

export const emptyGraph = (): Graph => ({ entities: {}, edges: {} });
