/** Wire types shared by the Worker API (producers) and the React app (consumers). */
import type { Issue } from './emailAuth';
import type { HeaderAudit, CookieInfo } from './security';
import type { IPScope } from './ip';

export type { Issue };

export interface ApiMeta { ts: string }
export type ApiResponse<T> =
  | { ok: true; data: T; meta: ApiMeta }
  | { ok: false; error: { code: string; message: string } };

export interface ProviderStatus { name: string; ok: boolean; ms: number; error?: string; skipped?: boolean }

/* ------------------------------------------------------------------- IP */
export interface IpLookup {
  ip: string;
  version: 4 | 6;
  scope: IPScope;
  scopeLabel: string;
  isPublic: boolean;
  ptrName: string;
  geo: { country: string | null; countryCode: string | null; region: string | null; city: string | null; postal: string | null; latitude: number | null; longitude: number | null; timezone: string | null } | null;
  network: { asn: string | null; org: string | null; isp: string | null; domain: string | null; prefix: string | null } | null;
  /** Network-type signals from ipapi.is (null when ipapi.is was unavailable and a fallback geo provider was used). */
  netType: {
    isVpn: boolean; isProxy: boolean; isTor: boolean; isDatacenter: boolean; isMobile: boolean; isCrawler: boolean; isAbuser: boolean;
    companyName: string | null; companyType: string | null; companyAbuserScore: string | null; asnAbuserScore: string | null;
    datacenter: string | null; vpnService: string | null;
  } | null;
  /** Which provider supplied the location/network fields. */
  geoSource: 'ipapi.is' | 'ipwho.is' | 'ipapi.co' | null;
  reverseDns: string[];
  exposure: { ports: number[]; hostnames: string[]; vulns: string[]; tags: string[]; cpes: string[] } | null;
  reputation: { abuseConfidence: number; totalReports: number; distinctReporters: number; lastReportedAt: string | null; usageType: string | null; isTor: boolean; isWhitelisted: boolean } | null;
  pulsedive: {
    risk: string; riskRecommended: string | null; observed: boolean; lastSeen: string | null; lastUpdated: string | null; link: string;
    threats: { name: string; category: string | null; risk: string | null }[];
    feeds: { name: string; category: string | null; organization: string | null }[];
    riskFactors: { description: string; risk: string | null }[];
  } | null;
  virustotal: { malicious: number; suspicious: number; harmless: number; undetected: number; reputation: number | null; votesMalicious: number; votesHarmless: number; asOwner: string | null; lastAnalysis: string | null; link: string; observed: boolean } | null;
  /** Public block / context lists that list this address (worker/_lib/feeds). Empty when none does; a feed that failed is a provider step. */
  feeds?: { id: string; label: string; weight: 'confirmed' | 'strong' | 'weak' | 'context'; means: string; stale: boolean }[];
  /** ThreatFox IOCs for this address (null when not checked). */
  threatfox?: { listed: boolean; families: string[]; types: string[]; confidence: number | null; reference: string | null } | null;
  flags: string[];
  providers: ProviderStatus[];
}

/* ----------------------------------------------------------------- File */
export interface FileReputation {
  hash: string;
  algo: 'md5' | 'sha1' | 'sha256';
  /** Best-known SHA-256 (the input itself, or taken from VirusTotal when an MD5/SHA-1 was given). */
  sha256: string | null;
  virustotal: {
    observed: boolean; malicious: number; suspicious: number; harmless: number; undetected: number;
    typeDescription: string | null; meaningfulName: string | null; names: string[]; size: number | null;
    md5: string | null; sha1: string | null; sha256: string | null; reputation: number | null; tags: string[];
    threatLabel: string | null; threatNames: string[]; threatCategories: string[];
    firstSeen: string | null; lastAnalysis: string | null; timesSubmitted: number | null; link: string;
  } | null;
  malwarebazaar: {
    observed: boolean; fileName: string | null; fileType: string | null; signature: string | null; tags: string[];
    firstSeen: string | null; reporter: string | null; deliveryMethod: string | null; originCountry: string | null; clamav: string[]; link: string;
  } | null;
  circl: { known: boolean; fileName: string | null; fileSize: number | null; trust: number | null; sources: string[]; knownMalicious: string | null } | null;
  hybrid: { observed: boolean; verdict: string | null; threatScore: number | null; avDetect: number | null; family: string | null; fileType: string | null; link: string } | null;
  /** ThreatFox IOCs linked to this hash (null when not checked). */
  threatfox?: { listed: boolean; families: string[]; types: string[]; confidence: number | null; reference: string | null } | null;
  flags: string[];
  providers: ProviderStatus[];
}

export interface FileUploadResult { analysisId: string; sha256: string; size: number; link: string }
/** A VirusTotal re-analysis of a file it already holds (no bytes sent). */
export interface FileReanalyseResult { analysisId: string; link: string }
/** A Hybrid Analysis sandbox submission. */
export interface HybridSubmitResult { jobId: string; sha256: string | null; link: string | null }
/** A Hybrid Analysis sandbox run: its state, and the verdict once completed. */
export interface HybridReport {
  id: string;
  state: 'queued' | 'in-progress' | 'completed' | 'error';
  error: string | null;
  verdict: string | null; threatScore: number | null; avDetect: number | null; family: string | null; environment: string | null; link: string | null;
}
/** A MalwareBazaar upload: newly inserted, or already in the database. */
export interface BazaarUploadResult { status: 'inserted' | 'known'; sha256: string; link: string }

export interface FileAnalysisReport {
  id: string;
  status: 'queued' | 'in-progress' | 'completed';
  sha256: string | null;
  stats: { malicious: number; suspicious: number; harmless: number; undetected: number; timeout: number; total: number } | null;
  detections: { engine: string; category: string; result: string | null }[];
  link: string | null;
}

/* ------------------------------------------------------------------ DNS */
export interface DnsRecordOut { name: string; type: string; ttl: number; data: string }
export interface DnsLookup {
  name: string;
  resolver: string;
  /** per record type */
  results: { type: string; status: string; authenticated: boolean; records: DnsRecordOut[] }[];
  providers: ProviderStatus[];
}
export interface DnsPropagation {
  name: string;
  type: string;
  consistent: boolean;
  resolvers: { resolver: string; status: string; ms: number; authenticated: boolean; records: DnsRecordOut[]; error?: string }[];
  note: string;
}

/* --------------------------------------------------------------- Domain */
export interface WhoisResult {
  domain: string;
  registered: boolean;
  /** Where the record came from: RDAP (registry data), or the APILayer WHOIS fallback for TLDs without RDAP. */
  source: 'rdap' | 'apilayer';
  registrar: { name: string | null; ianaId: string | null; url: string | null; abuseEmail: string | null; abusePhone: string | null } | null;
  dates: { registered: string | null; updated: string | null; expires: string | null };
  ageDays: number | null;
  daysToExpiry: number | null;
  status: string[];
  nameservers: string[];
  dnssecSigned: boolean | null;
  rdapUrl: string | null;
  issues: Issue[];
}

export interface CertEntry {
  id: number | string;
  commonName: string;
  names: string[];
  issuer: string;
  notBefore: string;
  notAfter: string;
  serial: string;
  loggedAt: string | null;
  validNow: boolean;
  daysRemaining: number;
}
export interface CertResult {
  domain: string;
  /** Which Certificate Transparency provider answered: ctlogs.dev (primary) or crt.sh (fallback). */
  source: 'ctlogs.dev' | 'crt.sh';
  total: number;
  active: number;
  certificates: CertEntry[];
  issuers: { issuer: string; count: number }[];
  subdomains: string[] | null;
  wildcard: boolean;
  note: string;
  issues: Issue[];
}

/** Mozilla HTTP Observatory scan summary (observatory-api.mdn.mozilla.net). */
export interface ObservatoryResult {
  grade: string | null;
  score: number | null;
  statusCode: number | null;
  scannedAt: string | null;
  detailsUrl: string;
  testsPassed: number | null;
  testsQuantity: number | null;
  failedTests: { name: string; title: string; result: string }[];
}

export interface HttpCheck {
  target: string;
  finalUrl: string;
  status: number;
  httpsReachable: boolean;
  httpUpgradesToHttps: boolean | null;
  chain: { url: string; status: number; location: string | null; ttfbMs: number; ip: string | null }[];
  totalMs: number;
  server: { header: string; value: string }[];
  contentType: string | null;
  /** null when no trustworthy response headers were obtained (e.g. only an HTTP 4xx/5xx error page). */
  audit: HeaderAudit | null;
  /** Where the audited headers came from. */
  headersSource: 'observatory' | 'direct' | null;
  observatory: ObservatoryResult | null;
  cookies: CookieInfo[];
  addresses: string[];
  issues: Issue[];
  providers: ProviderStatus[];
}

/* ---------------------------------------------------------------- Email */
export interface EmailAuth {
  domain: string;
  hasMx: boolean;
  mx: { priority: number; host: string }[];
  spf: { found: boolean; records: number; parsed: import('./emailAuth').SpfAnalysis | null; totalLookups: number | null; issues: Issue[] };
  dmarc: { found: boolean; foundAt: string | null; parsed: import('./emailAuth').DmarcAnalysis | null; issues: Issue[] };
  dkim: { selector: string; found: boolean; parsed: import('./emailAuth').DkimAnalysis | null }[];
  mtaSts: { found: boolean; record: string | null };
  summary: import('./emailAuth').AuthSummary;
  providers: ProviderStatus[];
}

/* -------------------------------------------------------------- Network */
export interface LatencySample { ok: boolean; status?: number; ttfbMs?: number; totalMs?: number; error?: string }
export interface LatencyResult {
  target: string;
  address: string | null;
  samples: LatencySample[];
  stats: { min: number; avg: number; max: number; jitter: number; successRate: number } | null;
  vantage: { colo: string | null; country: string | null; note: string };
}

/* ------------------------------------------------------------------ URL */
export type UrlSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type UrlVerdict = 'malicious' | 'suspicious' | 'no_detections' | 'unknown';

/** One finding. `source` is 'heuristic' for local checks, otherwise the provider that reported it. */
export interface UrlSignal {
  id: string;
  severity: UrlSeverity;
  source: string;
  title: string;
  detail?: string;
  /** true when an authoritative source confirms the exact URL (enough on its own for a "malicious" verdict) */
  confirmed?: boolean;
  link?: string;
  /** How sure the rule is of what it saw (page findings set it). */
  confidence?: 'low' | 'medium' | 'high';
  /** Short plain-text evidence (capped excerpts, hosts, form structure). Hostile text: rendered escaped, never as HTML. */
  evidence?: string[];
  /**
   * Findings that describe the same thing (e.g. one credential form seen by several page rules) share a group: all are
   * shown, but assessUrl counts only the strongest of each group toward the score and verdict.
   */
  group?: string;
  /**
   * Only on the conclusive-tier findings (`sandbox-conclusive-*`, `sandbox-partial-*`, shared/pageConclusive.ts): the
   * independent signals a hard-coded technique needs, which of them matched, and the evidence for each. assessUrl
   * re-validates it (shared/conclusive.ts) before it may return "malicious" from page evidence alone.
   */
  combination?: Combination;
}

/** One required signal of a conclusive combination (A, B, C …) and its evidence (a capped excerpt), or null. */
export interface CombinationSignal { key: string; label: string; matched: boolean; evidence: string | null }
/** The evaluation of one conclusive technique on one page: conclusive only when every required signal matched. */
export interface Combination { technique: string; name: string; conclusive: boolean; signals: CombinationSignal[]; missing: string[] }

export interface UrlTraceHop { url: string; status: number | null; location: string | null; ip: string | null; ms: number; contentType: string | null; download: boolean; error?: string }

export interface UrlLookup {
  input: string;
  url: string;
  lookupUrl: string;
  parts: {
    scheme: string; host: string; hostUnicode: string; isIp: boolean; ipObfuscated: boolean; port: number | null;
    path: string; query: string; hasUserinfo: boolean; registrableDomain: string | null; tld: string | null; platform: string | null;
  };
  verdict: UrlVerdict;
  /** 0-100 risk score (informational; the verdict is decided by the rules in shared/url.ts) */
  score: number;
  confidence: 'high' | 'medium' | 'low';
  summary: string;
  /** intelligence sources that returned a usable verdict for this URL (not merely a response) */
  checked: number;
  attempted: number;
  signals: UrlSignal[];
  intel: {
    urlhaus: { listed: boolean; status: string | null; threat: string | null; tags: string[]; dateAdded: string | null; reference: string | null; host: { listed: boolean; urlCount: number; online: number; blacklists: Record<string, string> } } | null;
    safeBrowsing: { matches: { threatType: string; platformType: string }[] } | null;
    cloudflareDns: { blocked: boolean | null; note: string } | null;
    virustotal: { found: boolean; malicious: number; suspicious: number; harmless: number; undetected: number; engines: string[]; lastAnalysis: string | null; categories: string[]; link: string | null } | null;
    pulsedive: { observed: boolean; risk: string | null; threats: string[]; feeds: string[]; link: string | null } | null;
    urlscan: { scans: number; exactMatches: number; latest: { date: string | null; url: string | null; country: string | null; malicious: boolean | null; score: number | null; categories: string[]; brands: string[]; resultUrl: string | null } | null } | null;
  };
  /** rank: position in the Tranco top-1M list of most visited sites (1 = most visited); null when not listed or not looked up. */
  domain: { name: string; ageDays: number | null; registered: string | null; registrar: string | null; resolves: boolean | null; addresses: string[]; rank?: number | null } | null;
  trace: { performed: boolean; hops: UrlTraceHop[]; finalUrl: string | null; error?: string } | null;
  providers: ProviderStatus[];
}

/* -------------------------------------------------- Email address reputation (IPQualityScore) */
/**
 * One IPQualityScore Email Validation result: facts about the MAILBOX itself (exists, abuse history, disposable ...).
 * IPQS's fraud score is deliberately not kept (29 Nov): it rates would-be shoppers, not senders of mail, and it flagged
 * genuine senders.
 */
export interface EmailReputation {
  email: string;
  domain: string;
  /** Whether the mailbox appears to exist. null when IPQS could not tell (timeout or temporary mail-server error). */
  valid: boolean | null;
  /** The mail server did not answer in time, so `valid` is unreliable. */
  timedOut: boolean;
  /** Temporary error, broken SMTP handshake or catch-all server: `valid` may be unreliable. */
  suspect: boolean;
  /** Verified abuse (chargebacks, fake sign-ups, ...) seen for this address in the past few days. */
  recentAbuse: boolean;
  /** Appeared in a recent third-party data breach. Context only: very many genuine addresses have. */
  leaked: boolean;
  disposable: boolean;
  /** Believed to be a spam trap. */
  honeypot: boolean;
  /** high / medium / low / none */
  spamTrapScore: string | null;
  frequentComplainer: boolean;
  catchAll: boolean;
  /** Role address such as admin@ or sales@. */
  generic: boolean;
  /** Major free provider such as Gmail or Outlook. */
  freeProvider: boolean;
  /** The domain has valid DNS / MX records. null when unknown. */
  dnsValid: boolean | null;
  /** high / medium / low */
  deliverability: string | null;
  /** -1 invalid · 0 rejects all mail · 1 temporary error · 2 accepts all mail · 3 verified */
  smtpScore: number | null;
  /** 0 invalid · 1 DNS ok, no mail server · 2 temporary rejection · 3 accepts all · 4 verified */
  overallScore: number | null;
  /** The top-level domain is often tied to abuse. */
  riskyTld: boolean;
  /** Likely intended domain when this one looks like a typo. */
  suggestedDomain: string | null;
  /** When IPQS first saw the address (ISO 8601) and the same as an age in words. */
  firstSeen: string | null;
  firstSeenHuman: string | null;
  /** Domain registration date (ISO 8601) and age in words. */
  domainRegistered: string | null;
  domainAgeHuman: string | null;
  providers: ProviderStatus[];
}

/* -------------------------------------------------- Email address check (UserCheck) */
/** Result of one UserCheck.com address check. Mostly DOMAIN-level facts about where the address lives. */
export interface EmailCheck {
  email: string;
  domain: string;
  /** Days since the domain was registered, per the registry (null when unknown). */
  domainAgeDays: number | null;
  /** Whether the domain can receive mail (null when the DNS lookup failed). */
  mx: boolean | null;
  disposable: boolean;
  /** Associated with spam or abuse (a domain can be spam without being disposable). */
  spam: boolean;
  /** Public mailbox service such as Gmail or Outlook. */
  publicDomain: boolean;
  relayDomain: boolean;
  /** Subdomain of a free or dynamic DNS service. */
  freeSubdomain: boolean;
  roleAccount: boolean;
  /** A well-known domain this one looks like a misspelling of. */
  didYouMean: string | null;
  spf: string | null;
  dmarc: string | null;
  providers: ProviderStatus[];
}
