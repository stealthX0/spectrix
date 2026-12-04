/** PBQ types. Everything here is plain data (JSON-safe) so drafts and codes can be stored. */
import type { Rng, Streams } from './rng';

export type TopicId = 'siem' | 'recon' | 'windows' | 'vuln' | 'intel' | 'ir' | 'firewall' | 'malware' | 'phishing' | 'webapp';
export type DomainName = 'Security Operations' | 'Vulnerability Management' | 'Incident Response and Management';
export type Level = 1 | 2 | 3;
export type Mode = 'practice' | 'exam' | 'mock';
export type TaskType = 'single' | 'multi' | 'dropdown' | 'order' | 'match' | 'hotspot' | 'terminal';
export type ArtifactKind = 'log' | 'table' | 'diagram' | 'email' | 'report' | 'terminal';

export interface Artifact {
  /** "A", "B", ... shown as "Exhibit A". */
  id: string;
  kind: ArtifactKind;
  title: string;
  /** Tool / source style label, e.g. "Splunk search results". */
  source?: string;
  lines: string[];
  /** Log/table timestamps are checked to be in time order unless this is false (e.g. Received headers, newest first). */
  ordered?: boolean;
  /**
   * 'reference': documented context the analyst correlates against (asset inventory, approved tooling, allow-lists,
   * change calendar). Evidence exhibits leave it unset.
   */
  role?: 'reference';
}

export interface Option { id: string; text: string }
export interface Row { id: string; label: string }

export interface DiagramNode { id: string; label: string; sub?: string; x: number; y: number }
export interface Diagram { width: number; height: number; nodes: DiagramNode[]; links: [string, string][]; zones?: { label: string; x: number; y: number; w: number; h: number }[] }

export interface EvidenceRef { artifactId: string; lines: number[] }

export interface AnswerKey {
  /** single / multi / hotspot (set), order (sequence). */
  ids?: string[];
  /** dropdown / match: rowId -> optionId. */
  rows?: Record<string, string>;
  /** terminal: the typed answer (compared after normalizeAnswer). */
  text?: string;
}

/** What the UI may render before submit. */
export interface PublicTask {
  id: string;
  type: TaskType;
  prompt: string;
  exhibitRefs: string[];
  points: number;
  topic: TopicId;
  domain: DomainName;
  concept: string;
  /** single/multi choices, order items, hotspot targets (labels), dropdown/match answer choices. */
  options: Option[];
  /** dropdown / match rows. */
  rows?: Row[];
  /** multi: "Select N" (undefined: select all that apply). */
  selectCount?: number;
  diagram?: Diagram;
  /** terminal: what kind of answer to type, e.g. "a number". */
  answerHint?: string;
  hintCount: number;
}

export interface Task extends Omit<PublicTask, 'hintCount'> {
  key: AnswerKey;
  /** Why right or wrong, per option id (single/multi/hotspot/order) or per row id (dropdown/match). */
  explanations: Record<string, string>;
  /** 2-3 sentence reason for the correct answer. */
  reason: string;
  takeaway: string;
  hints: [string, string];
  evidenceRefs: EvidenceRef[];
  /** "Explain more" text. */
  more?: string;
  /** Distractor ids that are deliberately plausible (difficulty knob); for terminal tasks, a plausible wrong value. */
  plausible?: string[];
  /** Rule ids the key was derived from (judgment tasks). */
  rules?: string[];
}

export interface WalkStep { text: string; evidenceRefs?: EvidenceRef[] }

export interface SegmentMeta {
  falsePositives: number;
  mixedFormat: boolean;
  /** Review 3: 'benign' when the whole alert turns out to be approved activity (closed as a false positive). */
  outcome?: 'malicious' | 'benign';
  /** Review 3: the messy L3 scenario this segment shows (see rules/triage.ts), if any. */
  messy?: 'ambiguous' | 'gap' | 'two-explanations' | 'benign';
  /** One or two sentences shown in the debrief: what the alert really was and the rule that settles it. */
  verdict?: string;
}

export interface PbqSegment {
  templateId: string;
  title: string;
  intro: string;
  context: string;
  variant: string;
  artifacts: Artifact[];
  /** Priority ordered; generation trims to the level's task count. */
  tasks: Task[];
  walkthrough: WalkStep[];
  meta: SegmentMeta;
  /** Recent-history fingerprint parts (hostnames, ranges, title). */
  fingerprint: string[];
  attribution?: string;
}

export interface CoreFacts {
  org: string;
  industry: string;
  domain: string;
  mailDomain: string;
  actorIp: string;
  actorIp2: string;
  c2Domain: string;
  serverIp: string;
  internalNet: string;
  users: { name: string; display: string; host: string; ip: string }[];
  dc: { host: string; ip: string };
  baseTime: number;
}

export interface Facts { [k: string]: unknown }

/** The redacted segment a solver reads (built by solverView()): exhibits and public tasks with opaque option ids. */
export interface SolverView {
  templateId: string;
  title: string;
  intro: string;
  context: string;
  artifacts: Artifact[];
  tasks: PublicTask[];
}

export interface SolverResult {
  keys: Record<string, AnswerKey>;
  /** Extra problems the solver found (e.g. evidence line lacks the signal). */
  problems: string[];
}

export interface PbqTemplate<F = any> {
  id: string;
  version: number;
  topic: TopicId;
  domain: DomainName;
  name: string;
  concepts: string[];
  variants: string[];
  provides: string[];
  accepts: string[];
  /**
   * Set once a template meets the review-3 structure targets (DIFFICULTY[level].targets): the guard then enforces them
   * (structureProblems) and the tests check its blind-guess score and that its reference exhibit is needed.
   */
  review3?: boolean;
  drawFacts(rng: Streams, level: Level, core?: CoreFacts): F;
  build(facts: F, rng: Streams, level: Level): PbqSegment;
  /**
   * Independent solver: re-derives keys from the rendered exhibit TEXT and public task text only (see solverView.ts):
   * no facts, keys, explanations, hints, evidence or meaningful option ids.
   */
  solve(seg: SolverView, level: Level): SolverResult;
}

export interface GeneratedPbq {
  code: string;
  templateIds: string[];
  seed: number;
  level: Level;
  title: string;
  intro: string;
  context: string;
  variant: string;
  artifacts: Artifact[];
  tasks: Task[];
  walkthrough: WalkStep[];
  targetMinutes: [number, number];
  fingerprint: string[];
  attribution?: string;
  metas: SegmentMeta[];
  sample?: boolean;
}

export interface PublicPbq extends Omit<GeneratedPbq, 'tasks' | 'walkthrough'> { tasks: PublicTask[] }

/** A candidate's answer has the same shape as the key. */
export type Answer = AnswerKey;

export type RngLike = Rng;
