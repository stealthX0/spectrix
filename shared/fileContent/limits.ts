/**
 * Hard limits for content analysis. Every constant is a ceiling; a trip is recorded on the Budget and shown to the analyst
 * as "analysis truncated", never dropped silently. Hostile files are the normal input here.
 */

/** Largest file analysed in the browser (everything is held in memory). */
export const MAX_LOCAL_BYTES = 100 * 1024 * 1024;

export const LIMITS = {
  maxInputBytes: MAX_LOCAL_BYTES,
  /** Entries read from one archive's directory. */
  maxEntriesPerArchive: 2000,
  /** Entries across the file and everything nested in it. */
  maxEntriesTotal: 5000,
  /** Bytes inflated or copied out of containers, all levels together. */
  maxTotalBytes: 128 * 1024 * 1024,
  /** Bytes taken out of one entry. */
  maxEntryBytes: 32 * 1024 * 1024,
  /** Uncompressed / compressed ceiling for an entry (zip-bomb defence). It also caps how far a lying header can make us inflate. */
  maxRatio: 250,
  /** Entries below this size are never judged by ratio (tiny files compress absurdly well). */
  ratioFloorBytes: 1024 * 1024,
  /** Container nesting: the file is depth 0. */
  maxDepth: 4,
  /** Characters of readable text kept per entry and in total. */
  maxTextPerEntry: 1_000_000,
  maxTextTotal: 4_000_000,
  /** URL hits collected before de-duplication, unique URLs kept, and unique URLs counted at most. */
  maxUrlHits: 5000,
  maxUrls: 500,
  maxUrlCount: 20_000,
  /** Findings kept, evidence lines per finding, and the readable-text excerpt shown. */
  maxFindings: 200,
  maxEvidence: 5,
  maxExcerpt: 8000,
  /** Facts (structured traits) collected by the extractors. */
  maxFacts: 3000,
  /** Soft wall-clock budget for the analysis; the Worker has a harder timeout on top. */
  maxParseMs: 25_000,
  /** Embedded files offered for hash lookup. */
  maxEmbedded: 200,
  /** Characters scanned by one rule pattern across all texts (each text is also capped at 600,000). */
  maxScanChars: 4_000_000,

  /* Per-format ceilings inside the extractors. Each one trips a named limit when reached, so a cut is never silent. */
  /** PDF bytes read: the first part and the last 2 MiB of a larger file (scripts are often appended at the end). */
  maxPdfBytes: 16 * 1024 * 1024,
  pdfTailBytes: 2 * 1024 * 1024,
  maxPdfStreams: 600,
  maxPdfStreamOut: 4 * 1024 * 1024,
  maxPdfStreamTotal: 32 * 1024 * 1024,
  maxPdfEmbedded: 5,
  maxPdfScripts: 50,
  maxPdfLinks: 500,
  maxPdfSubmits: 20,
  /** RTF bytes read, \objdata objects decoded, and hex characters taken from one object. */
  maxRtfBytes: 16 * 1024 * 1024,
  maxRtfObjects: 10,
  maxRtfObjectHex: 8 * 1024 * 1024,
  maxRtfFields: 500,
  /** OLE: VBA projects and modules read, nested objects opened, text read from streams, and the largest non-document stream read for strings. */
  maxVbaProjects: 4,
  maxVbaModules: 80,
  maxVbaModuleBytes: 4 * 1024 * 1024,
  maxOleChildren: 10,
  maxOleTextBytes: 8 * 1024 * 1024,
  maxOleStringStream: 512 * 1024,
  /** OOXML / ODF parts read for text and relationships. */
  maxRelsParts: 400,
  maxWordParts: 60,
  maxSheets: 80,
  maxSlides: 200,
  maxPropertyParts: 40,
  maxOdfScripts: 40,
  /** HTML: scripts read, data: URIs looked at, forms read. */
  maxScripts: 100,
  maxDataUris: 50,
  maxForms: 50,
  /** OneNote embedded files opened. */
  maxOneNoteFiles: 20,
} as const;

/** The browser kills the analysis worker after this long, whatever it is doing (a regex that never ends included). */
export const CONTENT_HARD_TIMEOUT_MS = 45_000;

export interface Truncation { limit: string; detail: string }

/** Counters shared by one analysis, plus the list of limits that tripped (each limit is listed once). */
export class Budget {
  entries = 0;
  bytes = 0;
  textChars = 0;
  facts = 0;
  urlHits = 0;
  readonly truncated: Truncation[] = [];
  private readonly seen = new Set<string>();
  constructor(readonly now: (() => number) | null = null, readonly maxMs: number = LIMITS.maxParseMs) {
    this.started = now ? now() : 0;
  }
  private readonly started: number;

  trip(limit: string, detail: string): void {
    if (this.seen.has(limit)) return;
    this.seen.add(limit);
    this.truncated.push({ limit, detail });
  }
  /** True once the soft time budget is spent (always false without a clock). */
  expired(): boolean {
    if (!this.now) return false;
    if (this.now() - this.started <= this.maxMs) return false;
    this.trip('time', `The ${Math.round(this.maxMs / 1000)} s time budget was spent.`);
    return true;
  }
  tripped(limit: string): boolean { return this.seen.has(limit); }
  elapsed(): number { return this.now ? Math.max(0, Math.round(this.now() - this.started)) : 0; }
}
