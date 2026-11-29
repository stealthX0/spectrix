import type { Finding } from '../fileAnalysis';
import type { Truncation } from './limits';

export type TextKind = 'text' | 'script' | 'macro' | 'formula' | 'html-source' | 'strings' | 'field';
export type UrlKind = 'text' | 'hyperlink' | 'relationship' | 'template' | 'form-action' | 'pdf-action' | 'macro' | 'script' | 'attribute';
export type Decoded = 'defanged' | 'url-encoded' | 'base64' | 'char-codes' | 'hex' | 'joined';

/** Readable content pulled from one entry. Kept in memory for the rules only; the report keeps a capped excerpt. */
export interface TextBlock { entry: string; kind: TextKind; text: string }
/** A structured trait an extractor saw (a relationship, a field, a stream). Rules turn facts into findings. */
export interface Fact { id: string; entry: string; detail?: string; excerpt?: string; data?: Record<string, string | number | boolean | string[]> }
export interface UrlHit { raw: string; kind: UrlKind; entry: string; decoded?: Decoded }

export interface Evidence { entry: string; excerpt: string }
export interface ContentFinding extends Finding {
  /** The rule that produced it (one place to add a rule, one test per rule). */
  rule: string;
  evidence?: Evidence[];
  /** Titles of findings from the existing static check that this one replaces, so one fact never scores twice. */
  supersedes?: string[];
  /** Set when the finding says part of the analysis is missing (a rule that could not run, wording that could not be read). */
  partial?: boolean;
  /** Lure wording only: the wording categories that matched (the phishing content analysis's ids: payroll, gift_card ...). */
  categories?: string[];
}

export type EntryStatus = 'opened' | 'listed' | 'not-opened';
export interface ContentEntry {
  id: number;
  parent: number | null;
  /** Display-safe path (control and bidirectional characters shown as <U+XXXX>). */
  path: string;
  depth: number;
  size: number | null;
  compressedSize: number | null;
  /** Detected type id (zip, ooxml, ole, pdf, html, script, pe, …). */
  kind: string;
  typeLabel: string;
  sha256: string | null;
  flags: string[];
  status: EntryStatus;
  reason: string | null;
}

export interface UrlSource { entry: string; kind: UrlKind; decoded?: Decoded }
export interface UrlRecord {
  /** Normalised by the URL parser, credentials and fragment removed. */
  url: string;
  host: string;
  sources: UrlSource[];
  hits: number;
  rank: number;
  reasons: string[];
  hasUserinfo: boolean;
}

export interface EmbeddedFile { entry: string; sha256: string; typeLabel: string; kind: string; size: number; flags: string[]; why: string }

export interface ContentReport {
  version: 1;
  name: string;
  size: number;
  sha256: string;
  kind: string;
  typeLabel: string;
  entries: ContentEntry[];
  findings: ContentFinding[];
  urls: UrlRecord[];
  urlTotal: number;
  urlsCut: number;
  urlsRejected: number;
  /** URLs left out as XML namespace identifiers (schemas.openxmlformats.org and the like), counted so the cut is visible. */
  urlsIgnored?: number;
  embedded: EmbeddedFile[];
  notOpened: { entry: string; reason: string }[];
  truncated: Truncation[];
  /** Capped excerpt of the readable text and macro source, for display only. */
  excerpt: string;
  stats: { files: number; urls: number; findings: number; bytesRead: number; ms: number };
  /** False when a limit tripped or something could not be opened: the result is partial. */
  complete: boolean;
}
