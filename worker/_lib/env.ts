export interface Env {
  /** Static assets binding (the built React app in dist/). Configured under [assets] in wrangler.toml. */
  ASSETS: Fetcher;
  /** Optional KV namespace for cross-isolate rate limiting. Falls back to per-isolate memory. */
  RATE_LIMIT?: KVNamespace;
  /** Requests allowed per client per minute (cost-weighted). Default 60. */
  RATE_LIMIT_PER_MIN?: string;
  /** Comma-separated list of extra origins allowed to call the API (CORS). Same-origin is always allowed. */
  ALLOWED_ORIGINS?: string;
  /** Required secret (32+ random characters) that signs the short-lived page tokens every API call must carry. Without it lookups are refused. */
  SESSION_SECRET?: string;
  /** Page-token lifetime in minutes (1 to 1440). Default 15; the app renews it automatically. */
  SESSION_TTL_MIN?: string;
  /** Optional provider keys. Every provider degrades gracefully when its key is absent. */
  ABUSEIPDB_API_KEY?: string;
  /** ipapi.is API key (optional): the primary IP provider works without one, a key gives a higher quota. https://ipapi.is */
  IPAPI_IS_API_KEY?: string;
  /** Pulsedive API key: threat-intel risk rating, linked threats and feeds for the IP. https://pulsedive.com */
  PULSEDIVE_API_KEY?: string;
  /** ctlogs.dev API key (optional): primary Certificate Transparency source. Works keyless with a small shared quota; a free key from https://account.ctlogs.dev raises it. */
  CTLOGS_API_KEY?: string;
  /** VirusTotal API key (free tier: ~4 req/min, 500/day): multi-engine verdicts for the IP. */
  VIRUSTOTAL_API_KEY?: string;
  /** Hybrid Analysis API key (free, https://www.hybrid-analysis.com): sandbox verdict for a SHA-256. */
  HYBRID_ANALYSIS_API_KEY?: string;
  /** APILayer WHOIS API key (free: 3,000 req/month): fallback for TLDs where RDAP has no record (.de, .io, ...). https://marketplace.apilayer.com/whois-api */
  APILAYER_API_KEY?: string;
  /** UserCheck.com API key: sender address / domain checks (disposable, spam, MX, domain age). Required for that check; without it the check is skipped. https://www.usercheck.com */
  USERCHECK_API_KEY?: string;
  USERCHECK_DAILY?: string;
  /** IPQualityScore API key: sender mailbox reputation (exists, recent abuse, disposable). Optional; without it the check is skipped. https://www.ipqualityscore.com */
  IPQS_API_KEY?: string;
  /** URL of the IPQS relay (relay/ipqs-vercel, e.g. https://<project>.vercel.app/api/ipqs). When set with IPQS_RELAY_SECRET, IPQS lookups go through it: IPQS rejects the key from Cloudflare Workers. */
  IPQS_RELAY_URL?: string;
  /** Shared secret for the IPQS relay (32+ characters, equal to RELAY_SECRET on the relay). */
  IPQS_RELAY_SECRET?: string;
  /** "false" hides on the dashboard why a sender address check fell back from IPQS to UserCheck (shown by default). The reason is always written to the Worker log. */
  IPQS_FALLBACK_DETAILS?: string;
  /** Daily cap on IPQS lookups (default 35). Once spent, sender address checks fall back to UserCheck for the rest of the day. */
  IPQS_DAILY?: string;
  /** One client's daily share of the IPQS budget (default 10). */
  IPQS_CLIENT_DAILY?: string;
  /** Azure Translator key (secret; free F0 tier: 2,000,000 characters a month): the server translator for non-English e-mails. Without it the browser's built-in translator is offered. */
  AZURE_TRANSLATOR_KEY?: string;
  /** Azure region of the Translator resource (e.g. "westeurope"); required unless the resource is global. */
  AZURE_TRANSLATOR_REGION?: string;
  /** Azure Translator endpoint: the global one by default, or a geography endpoint (api-eur / api-nam / api-apc.cognitive.microsofttranslator.com) to keep processing in one area. */
  AZURE_TRANSLATOR_ENDPOINT?: string;
  /** Optional daily character cap on Azure Translator. No cap by default: Azure's free 2,000,000 characters a month is the limit. */
  AZURETRANSLATOR_DAILY?: string;
  /** "false" switches server translation (Azure Translator) off. */
  TRANSLATE_CONTENT?: string;
  /**
   * Browserless.io API token (secret): the URL sandbox (rendered capture + interactive live view). Optional; without it the
   * sandbox is shown as not configured. It is only ever sent to the Browserless region host, in the query string the
   * BrowserQL API requires, and never appears in a response, a log line or an error message. https://www.browserless.io
   */
  BROWSERLESS_API_KEY?: string;
  /**
   * Fallback Browserless tokens (secrets, optional), each for a separate account: a new browser is started with the next
   * key when the one before is refused with 429 (monthly units used up, or its browser slots in use) or 401/403. Same
   * handling as BROWSERLESS_API_KEY; either fallback also works without the main key.
   */
  BROWSERLESS_API_KEY_2?: string;
  BROWSERLESS_API_KEY_3?: string;
  /** Browserless shared-fleet region: sfo (default), lon or ams. public/_headers allows all three in frame-src. */
  BROWSERLESS_REGION?: string;
  /** Daily cap on estimated Browserless units (default 30, about 1,000 a month: the Free allowance). */
  BROWSERLESS_DAILY?: string;
  /** URL intelligence sources (all optional) */
  /** abuse.ch Auth-Key (free, https://auth.abuse.ch): one key serves URLhaus (URL Intelligence) and MalwareBazaar (File Analysis). */
  ABUSECH_AUTH_KEY?: string;
  GOOGLE_SAFE_BROWSING_API_KEY?: string;
  URLSCAN_API_KEY?: string;
  /** OTX (LevelBlue / AlienVault) key, free with an account at otx.alienvault.com: passive DNS and pulses for graph pivots. */
  OTX_API_KEY?: string;
  /** OpenPhish feed URL override (optional, https only). The free community feed (https://openphish.com/feed.txt) is used by default and needs no key. */
  OPENPHISH_FEED_URL?: string;
  /** Optional overrides for the global per-provider quota budgets (see takeProviderBudget). Defaults match free tiers. */
  VIRUSTOTAL_RPM?: string;
  VIRUSTOTAL_DAILY?: string;
  APILAYER_DAILY?: string;
  ABUSEIPDB_DAILY?: string;
  PULSEDIVE_RPM?: string;
  PULSEDIVE_DAILY?: string;
  HYBRIDANALYSIS_RPM?: string;
  HYBRIDANALYSIS_DAILY?: string;
  SAFEBROWSING_DAILY?: string;
  URLSCAN_RPM?: string;
  /** Daily cap on ThreatFox graph pivots (default 500). */
  THREATFOX_DAILY?: string;
  /** Daily cap on OTX requests from graph pivots (default 1000; each pivot makes two). */
  OTX_DAILY?: string;
  OPENPHISH_DAILY?: string;
  /** Daily cap on ThreatFox checks inside URL, IP and hash lookups (default 1500; one client may use 300). */
  THREATFOXLOOKUP_DAILY?: string;
  THREATFOXLOOKUP_CLIENT_DAILY?: string;
  /** Comma-separated threat-feed ids to switch off (feodo, spamhausdrop, torexit, m365endpoints); each shows as a skipped step. */
  FEEDS_DISABLED?: string;
  /**
   * Subrequests one request may make (fetches, followed redirects and Cache API calls). Default 50, the Workers Free
   * plan's limit; set e.g. 1000 on a paid plan (Paid allows 10,000). See worker/_lib/subrequests.ts.
   */
  SUBREQUEST_LIMIT?: string;
  /** Redirects the URL lookup follows when the link is visited (default 5, at most 8). */
  TRACE_MAX_HOPS?: string;
  /** Optional GUID for Microsoft's 365 endpoint web service (ClientRequestId). Without it one is generated per deployment and kept in RATE_LIMIT KV. */
  M365_CLIENT_REQUEST_ID?: string;
  /** Daily caps on feed downloads (defaults: Feodo 96, Spamhaus DROP 24, Tor exits 96, Microsoft 365 ranges 24). */
  FEODO_DAILY?: string;
  SPAMHAUSDROP_DAILY?: string;
  TOREXIT_DAILY?: string;
  M365ENDPOINTS_DAILY?: string;
}

/** Minimal request context handed to every route handler and to the middleware. */
export interface Ctx {
  request: Request;
  env: Env;
  waitUntil(p: Promise<unknown>): void;
  /** In the middleware: runs the matched route (or, for non-API paths, the static asset). */
  next(): Promise<Response>;
}

export type Handler = (ctx: Ctx) => Promise<Response> | Response;
