# Data processors

Spectrix sends the indicators an analyst looks up (IP addresses, domains, URLs, e-mail addresses, file hashes and, with
consent, files) to outside services. Some of those indicators belong to possible victims or customers, so each service
that receives them is a data processor or an independent recipient, and most are based in the US.

This document is the list of those services. It belongs to the deployment owner and must be kept current:

* **Adding a provider:** add a row here in the same change that adds the call in `worker/`.
* **Reviewing:** before a provider is switched on for a deployment, and at least once a year, someone fills in the
  review columns in [Review status](#review-status): the terms that apply to the key in use (free, non-commercial,
  commercial), whether a data-protection agreement (DPA) exists and is signed, where the data is processed, what the
  provider keeps and for how long, and whether it shares submissions with others.
* **Turning a provider off:** a provider with an API key is off when its secret is not set (`npx wrangler secret delete
  <NAME>`); it then shows as a visible skipped step, never as a clean result. A provider that is not needed should be
  off. Keyless providers are listed with how they can be avoided.

Analysts must not submit internal or customer data they would not share with these services, and must never upload
internal or confidential documents (see the usage note on the phishing form and the File Analysis page).

## What is not sent

* Pasted e-mail bodies, raw headers, subjects, display names, file names and attachment bytes are not sent to any
  provider, except: non-English wording is sent to the translator below; a file dropped on the File Analysis page is
  uploaded automatically to VirusTotal, Hybrid Analysis and MalwareBazaar; and on the phishing page a file goes to
  VirusTotal only when the analyst ticks the upload box.
* The File Analysis page opens documents, archives and scripts locally. What it sends on from the contents are the URLs
  it finds inside (ranked, ten to the passive URL lookup, and up to three to the rendered-page capture, never a link
  that carries a token or e-mail address) and the SHA-256 of embedded files (top six, to the hash lookup). Extracted
  text leaves the browser only when it is not English, to the translator above; macro source never does (see
  file-content-analysis.md). The phishing page reads the content of every attachment it holds in the same way.
* Private and reserved IP addresses are analysed locally and never sent.
* The browser app loads no third-party scripts, fonts or analytics. All provider calls are made by the Worker.

## Hosting

| Service | Role | Data it sees | Notes |
| --- | --- | --- | --- |
| Cloudflare (Workers, Cache API, KV) | Runs the API and serves the app | Every request: indicators, analyst IP addresses | Logs and traces are off in `wrangler.toml`; every lookup sends its indicator in a POST body, never in a request URL (query strings are redacted as well). Lookup results are not cached: every response is `no-store`, and the edge cache holds only the public OpenPhish feed. KV holds quota counters only. |
| Vercel (`relay/ipqs-vercel`) | Relays the IPQualityScore check, because IPQS refuses calls from Cloudflare | Sender e-mail address (POST body) | The relay stores nothing; Vercel's platform logs record the request but not the body. Only needed when IPQS is used. |
| Microsoft Azure Translator | Translates non-English e-mail wording, and the non-English prose found inside files (File page and phishing attachments) | Subject and body text, or the text extracted from a file (never the file), up to 20,000 characters | Optional (`AZURE_TRANSLATOR_KEY`). The default endpoint in `wrangler.toml` is the EU one (`api-eur`). `TRANSLATE_CONTENT = "false"` stops sending text to any server; the browser's on-device translator is used instead. Cloudflare Workers AI is no longer used. |

## Providers by indicator

| Provider | Data sent | Used by | Key (Worker secret) | How to turn it off |
| --- | --- | --- | --- | --- |
| ipapi.is (fallbacks ipwho.is, ipapi.co) | IP address | IP lookup, phishing sender | `IPAPI_IS_API_KEY` (optional) | Keyless; remove from `worker/api/ip/lookup.ts` |
| RIPEstat (RIPE NCC) | IP address, ASN, prefix | IP lookup, graph pivots | none | Keyless |
| Shodan InternetDB | IP address | IP lookup | none | Keyless |
| AbuseIPDB | IP address | IP lookup, phishing sender | `ABUSEIPDB_API_KEY` | Unset the key |
| Pulsedive | IP, URL | IP and URL lookup | `PULSEDIVE_API_KEY` | Unset the key |
| VirusTotal (Google) | IP, domain, URL (report lookup only), file hash; the file itself (every file dropped on the File page; on the phishing page only with consent) | IP, URL, file, phishing, graph pivots | `VIRUSTOTAL_API_KEY` | Unset the key. Uploaded files are shared with VirusTotal's partners and can be downloaded by its subscribers. |
| Cloudflare DNS-over-HTTPS (1.1.1.1 and 1.1.1.2 security resolver) | Domain / hostname | DNS, e-mail auth, URL lookup | none | Part of the hosting provider |
| Google Public DNS (dns.google) | Domain / hostname | DNS and propagation | none | Keyless |
| rdap.org and the registries it redirects to | Domain | Domain WHOIS | none | Keyless |
| Tranco (tranco-list.eu) | Registrable domain of each looked-up URL (never the full URL) | URL lookup (popularity rank; context only, never risk) | none | Keyless; capped at 30 a minute and 3,000 a day (`TRANCO_RPM`, `TRANCO_DAILY`) |
| APILayer WHOIS | Domain (TLDs without RDAP) | Domain WHOIS | `APILAYER_API_KEY` | Unset the key |
| ctlogs.dev, fallback crt.sh (Sectigo) | Domain | Domain certificates | `CTLOGS_API_KEY` (optional) | Keyless |
| Mozilla HTTP Observatory | Domain | Domain HTTP check (active) | none | Keyless |
| urlscan.io | Domain, URL (search only, no submission) | URL lookup, graph pivots | `URLSCAN_API_KEY` (optional) | Keyless search; unset the key to lower use |
| AlienVault OTX (LevelBlue) | Domain, hostname, IP | Graph pivots | `OTX_API_KEY` | Unset the key |
| abuse.ch: URLhaus, ThreatFox, MalwareBazaar | URL, domain, IP, file hash; every file dropped on the File page (uploaded anonymously to MalwareBazaar, which publishes it as a malware sample) | URL, file, phishing, graph pivots | `ABUSECH_AUTH_KEY` | Unset the key |
| Google Safe Browsing | URL | URL lookup, phishing links | `GOOGLE_SAFE_BROWSING_API_KEY` | Unset the key |
| OpenPhish | Nothing: the public feed is downloaded and matched locally | URL lookup, phishing links | none | Not a processor |
| IPQualityScore | Sender e-mail address; IPQS also probes the address's mail server | E-mail reputation, phishing sender | `IPQS_API_KEY` or `IPQS_RELAY_URL` + `IPQS_RELAY_SECRET` | Unset the key / relay |
| UserCheck.com | Sender e-mail address | Fallback for IPQS | `USERCHECK_API_KEY` | Unset the key |
| CIRCL hashlookup | File hash | File analysis | none | Keyless |
| Hybrid Analysis (CrowdStrike) | File hash (SHA-256); every file dropped on the File page (submitted to the sandbox; public on a free key) | File analysis | `HYBRID_ANALYSIS_API_KEY` | Unset the key |
| Browserless.io | URL (and anything the analyst does in the live view); Browserless's browser visits the page | URL sandbox (opt-in per URL); automatic capture after a URL lookup; File page (up to 3 extracted URLs); phishing page (only when "Visit the links" is ticked; up to 4 pages per message: top attachment link, sender domain, Reply-To / contact-address domain at another organisation, top body link; recipient-specific links included, without Outlook's xsdata/sdata parameters) | `BROWSERLESS_API_KEY` | Unset the key. Request logs searchable for 8 hours on the Free plan; session replay is not enabled. See docs/url-sandbox.md |
| The investigated site itself | A request to the link (headers only, up to 8 redirects) | URL page always; phishing and graph only when the analyst opts in | none | Active check, labelled in the UI |

## Review status

Fill in one row per provider that is switched on for the deployment. "Terms" is the licence that applies to the key
actually in use; "DPA" is whether a data-protection agreement covers the organisation's use; "Location" is where the
provider processes the data; "Retention / sharing" is what the provider says it keeps and who else sees it.

| Provider | Terms of the key in use | DPA | Location | Retention / sharing | Reviewed by, date | Decision |
| --- | --- | --- | --- | --- | --- | --- |
| Cloudflare | | | | | | |
| Vercel | | | | | | |
| Microsoft Azure Translator | | | | | | |
| ipapi.is / ipwho.is / ipapi.co | | | | | | |
| RIPEstat | | | | | | |
| Shodan InternetDB | | | | | | |
| AbuseIPDB | | | | | | |
| Pulsedive | | | | | | |
| VirusTotal | Public API: non-commercial use only | | | Uploads shared with partners and subscribers | | |
| Google Public DNS | | | | | | |
| rdap.org | | | | | | |
| tranco-list.eu | | | | | | |
| APILayer WHOIS | | | | | | |
| ctlogs.dev / crt.sh | | | | | | |
| Mozilla HTTP Observatory | | | | | | |
| urlscan.io | | | | | | |
| AlienVault OTX | | | | | | |
| abuse.ch | | | | | | |
| Google Safe Browsing | Free tier: non-commercial use only | | | | | |
| IPQualityScore | | | | | | |
| UserCheck.com | | | | | | |
| CIRCL hashlookup | | | | | | |
| Hybrid Analysis | | | | | | |
| Browserless.io | | | | | | |

Open points from the technical and privacy review (revision 3): the free or non-commercial terms of several keys
(VirusTotal public API, Google Safe Browsing) need a check with legal or procurement, and the IPQS relay exists to get
around IPQS refusing calls from Cloudflare, which should be checked against IPQS's terms.
