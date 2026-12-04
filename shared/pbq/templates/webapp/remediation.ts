/**
 * Web app 2: remediation choices for web findings. An exam-sized DAST export (real findings, scanner false positives,
 * a probe that only reached the WAF block page, and many informational rows): choose the root-cause fix for each real
 * finding, spot the false positives (encoded output, a frame header missing on a JSON-only endpoint, a traversal that
 * got the not-found page), treat a WAF-blocked probe as unconfirmed (retest with the scanner allow-listed), pick the
 * first fix, map a finding to its OWASP category, choose an interim control for the vendor module that cannot change
 * yet (VM rules via rules/vuln.ts) and confirm fixes by retesting. The AppSec register (reference) says which paths are
 * JSON-only, what the not-found page looks like, which component belongs to the vendor, and how the WAF and the scanner
 * allow-list work. The anchor is the scanner's headline finding: real (plain), a false positive (benign), or the
 * WAF-blocked probe (L3 gap: unconfirmed until a retest past the WAF).
 */
import { cells } from '../../engines/log';
import { classifyInterim, interimVerdict, type InterimAction } from '../../rules/vuln';
import { choiceByLabel } from '../../solverView';
import type { Streams } from '../../rng';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, multi, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Find = 'sqli' | 'xss' | 'idor' | 'csrf' | 'cookie' | 'ssrf' | 'traversal' | 'frame';
type Fp = 'fp-xss' | 'fp-frame' | 'fp-trav';
type Variant = 'plain' | 'benign' | 'gap';
interface Spec { title: string; path: string; evidence: string; evidenceL3?: string; path2: string; evidence2: string; cvss: number; fix: string; owasp: string }
const F: Record<Find, Spec> = {
  // Real findings share titles with the scanner's false positives (SQL injection, XSS, clickjacking, traversal): the
  // evidence, not the title, decides.
  sqli: { title: 'SQL injection', path: '/login', evidence: "POST username=admin'-- → 302 to /dashboard without a password", evidenceL3: 'POST username=admin%27-- → 302 to /dashboard without a password', path2: '/reports', evidence2: "from=2024-01-01' OR '1'='1 lists every customer’s reports", cvss: 9.8, fix: 'fx-param', owasp: 'Injection' },
  xss: { title: 'Reflected cross-site scripting', path: '/search', evidence: 'q=<script>alert(1)</script> is returned unencoded in the page', evidenceL3: 'q=%3Cscript%3Ealert(1)%3C/script%3E is returned unencoded as <script>alert(1)</script>', path2: '/catalog', evidence2: 'sort="><svg onload=alert(2)> is written back into the page unencoded', cvss: 6.1, fix: 'fx-encode', owasp: 'Injection' },
  idor: { title: 'Insecure direct object reference', path: '/api/orders/10452', evidence: 'User B requesting order 10452 receives user A’s order', path2: '/api/invoices/2231', evidence2: 'User B requesting invoice 2231 receives user A’s invoice', cvss: 6.5, fix: 'fx-authz', owasp: 'Broken Access Control' },
  csrf: { title: 'Cross-site request forgery', path: '/account/email', evidence: 'State-changing POST has no anti-CSRF token; a cross-site form changes the email', path2: '/account/phone', evidence2: 'A cross-site form changes the phone number; the POST carries no anti-CSRF token', cvss: 6.5, fix: 'fx-csrf', owasp: 'Broken Access Control' },
  cookie: { title: 'Session cookie without protective flags', path: '/', evidence: 'Set-Cookie: session=…; Path=/ (no Secure, no HttpOnly)', path2: '/partner', evidence2: 'Set-Cookie: psession=…; Path=/partner (no Secure, no HttpOnly)', cvss: 4.3, fix: 'fx-flags', owasp: 'Security Misconfiguration' },
  ssrf: { title: 'Server-side request forgery', path: '/fetch', evidence: 'url=http://10.0.0.1/admin returns the internal admin page', evidenceL3: 'url=http%3A%2F%2F10.0.0.1%2Fadmin returns the internal admin page', path2: '/preview', evidence2: 'link=http://10.0.0.20:8500/v1/kv/ returns the internal configuration store', cvss: 8.6, fix: 'fx-allow', owasp: 'Server-Side Request Forgery' },
  frame: { title: 'Clickjacking: frame protection missing', path: '/account/settings', evidence: 'The account settings page loads inside a cross-site iframe; no X-Frame-Options or CSP frame-ancestors', path2: '/account/payment', evidence2: 'The payment page renders inside a cross-site iframe; no frame-ancestors policy', cvss: 4.3, fix: 'fx-frame', owasp: 'Insecure Design' },
  traversal: { title: 'Path traversal', path: '/download', evidence: 'file=../../etc/passwd returns lines starting root:x:0:0', evidenceL3: 'file=..%2F..%2Fetc%2Fpasswd returns lines starting root:x:0:0', path2: '/export', evidence2: 'name=../../app/config.yml returns the database connection settings', cvss: 7.5, fix: 'fx-canon', owasp: 'Broken Access Control' },
};
const FIXES = [
  { id: 'fx-param', text: 'Parameterized queries' }, { id: 'fx-encode', text: 'Context-aware output encoding' }, { id: 'fx-authz', text: 'Server-side ownership check on every record' },
  { id: 'fx-csrf', text: 'Anti-CSRF tokens and SameSite cookies' }, { id: 'fx-flags', text: 'Set the Secure and HttpOnly attributes' }, { id: 'fx-allow', text: 'Allow-list outbound destinations' }, { id: 'fx-canon', text: 'Canonicalize the resolved name; allow-list files' },
  { id: 'fx-frame', text: 'A CSP policy limiting which sites may embed it' },
];
interface FpSpec { title: string; path: string; evidence: (nf: number) => string; cvss: number; why: string }
const FPS: Record<Fp, FpSpec> = {
  'fp-xss': { title: 'Reflected cross-site scripting', path: '/help', evidence: () => 'q=<script> is returned as &lt;script&gt; (HTML-encoded)', cvss: 6.1, why: 'the payload comes back encoded, so the browser shows it as text' },
  'fp-frame': { title: 'Clickjacking: frame protection missing', path: '/api/v1/status', evidence: () => 'The response has no X-Frame-Options or frame-ancestors header', cvss: 4.3, why: 'the register says /api/v1/ is JSON-only, and a JSON response renders no page that could be framed' },
  'fp-trav': { title: 'Path traversal', path: '/files/get', evidence: (nf) => `name=../../etc/passwd → 200 with a ${nf}-byte body`, cvss: 7.5, why: 'the body is exactly the not-found page the register describes, so no file came back' },
};
/** A probe that only reached the WAF block page proves nothing either way: the flaw may sit behind the WAF. */
const WAF = { title: 'SQL injection', path: '/products', evidence: 'id=1\' → 403 “Request blocked by WAF” page; no database error', cvss: 9.8 };
/** Why each root-cause fix works (debrief text). */
const FIX_WHY: Record<Find, string> = {
  sqli: 'Input is bound as data and cannot change the query.',
  xss: 'Input is written back as text for its HTML, attribute or script context, not as markup.',
  idor: 'The server confirms the caller owns the object before returning it.',
  csrf: 'A forged cross-site request lacks the secret token, and SameSite stops the browser sending the session cookie with it.',
  cookie: 'Secure keeps the cookie off plain HTTP and HttpOnly hides it from scripts.',
  ssrf: 'The server only fetches from approved destinations, so internal addresses are refused.',
  traversal: 'The resolved path is checked against the allowed files, so ../ cannot escape the folder.',
  frame: 'With CSP frame-ancestors (or X-Frame-Options) the browser refuses to render the page inside another site’s frame.',
};
const OWASP = ['Injection', 'Broken Access Control', 'Security Misconfiguration', 'Server-Side Request Forgery', 'Insecure Design', 'Cryptographic Failures', 'Vulnerable and Outdated Components', 'Software and Data Integrity Failures', 'Security Logging and Monitoring Failures'];
/** Informational rows a DAST export lists alongside its findings (no risk on their own). */
const INFO: [string, string][] = [
  ['Server version disclosed', 'Server: nginx/1.24.0 in the response headers'],
  ['Cacheable HTTPS response', 'Cache-Control: public, max-age=3600'],
  ['Robots file found', 'robots.txt lists /search and /cart as disallowed'],
  ['Form field allows autocomplete', 'The input has no autocomplete=off attribute'],
  ['Timestamp in response body', 'A Unix time value appears in the page source'],
  ['Strict-Transport-Security set', 'max-age=31536000; includeSubDomains'],
  ['Email address in page', 'A support mailbox address appears in the footer'],
  ['Directory listing check', 'No directory index returned'],
  ['Content-Type options set', 'X-Content-Type-Options: nosniff'],
  ['Comment in HTML source', 'An HTML comment names the build number'],
];
const INFO_PATHS = ['/', '/about', '/contact', '/help/faq', '/static/app.js', '/static/site.css', '/images/logo.png', '/cart', '/checkout', '/news', '/careers', '/terms', '/privacy', '/stores'];

interface Facts { kind: Variant; finds: Find[]; extra: Find; dup: Find; fps: Fp[]; waf: boolean; ask: number; nf: number; level: Level; org: string; app: string }

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const drawn: Variant = level === 1 ? 'plain' : level === 2 ? (f.chance(0.1) ? 'benign' : 'plain') : f.weighted<Variant>([['benign', 0.17], ['gap', 0.3], ['plain', 0.53]]);
  const kind: Variant = core ? 'plain' : drawn;
  const five = f.sample<Find>(['sqli', 'xss', 'idor', 'csrf', 'cookie', 'ssrf', 'traversal', 'frame'], 5);
  const nFp = (level === 1 ? 1 : 2) + (kind === 'benign' ? 1 : 0);
  return {
    kind, finds: five.slice(0, 4), extra: five[4], dup: five[1], fps: f.sample<Fp>(['fp-xss', 'fp-frame', 'fp-trav'], nFp), waf: level > 1 || kind === 'gap' || f.chance(0.5),
    ask: f.int(0, 3), nf: f.int(1180, 1320), level, org: core?.org ?? f.pick(['Meridian Retail Group', 'Pinecrest University', 'Calder Freight', 'Brightwater Credit Union']), app: f.pick(['customer portal', 'partner portal', 'booking site']),
  };
}

interface Row { id: string; sev: string; title: string; path: string; evidence: string; cvss: number; kind: Find | Fp | 'waf' | 'info'; role: 'real' | 'fp' | 'waf' | 'info' }
const sevOf = (c: number) => (c >= 9 ? 'Critical' : c >= 7 ? 'High' : c >= 4 ? 'Medium' : c > 0 ? 'Low' : 'Info');
const VERDICT = {
  confirmed: 'Real: its evidence shows the attack worked',
  fp: 'False positive: its evidence shows it failed',
  unknown: 'Unconfirmed: the probe never reached the app',
  title: 'Real: the finding’s title and score say so',
  waf: 'Close it: the site’s WAF already covers this',
  every: 'Real: a scanner finding is real until disproven',
} as const;
type VKey = keyof typeof VERDICT;

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const o = r.order; const n = r.noise;
  const kind = fa.kind; const benign = kind === 'benign'; const gapK = kind === 'gap';
  const nOpts = level === 1 ? 4 : level === 2 ? 5 : 6;
  const vendorFind = fa.finds[0];
  const ev3 = (x: Find) => (level === 3 && F[x].evidenceL3 ? F[x].evidenceL3! : F[x].evidence);
  type Raw = Omit<Row, 'id' | 'sev'>;
  const realRaw: Raw[] = [
    ...fa.finds.map((x) => ({ title: F[x].title, path: (x === vendorFind ? '/vendor-module' : '') + F[x].path, evidence: ev3(x), cvss: F[x].cvss, kind: x, role: 'real' as const })),
    { title: F[fa.dup].title, path: F[fa.dup].path2, evidence: F[fa.dup].evidence2, cvss: F[fa.dup].cvss, kind: fa.dup, role: 'real' as const },
  ];
  // The headline: an extra real finding (plain), an extra false positive (benign) or the WAF-blocked probe (gap).
  const hRaw: Raw | null = kind === 'plain' ? { title: F[fa.extra].title, path: F[fa.extra].path, evidence: ev3(fa.extra), cvss: F[fa.extra].cvss, kind: fa.extra, role: 'real' } : null;
  const fpRaw: Raw[] = fa.fps.map((x) => ({ title: FPS[x].title, path: FPS[x].path, evidence: FPS[x].evidence(fa.nf), cvss: FPS[x].cvss, kind: x, role: 'fp' as const }));
  const wafRaw: Raw[] = fa.waf ? [{ ...WAF, kind: 'waf', role: 'waf' }] : [];
  const main = [...realRaw, ...(hRaw ? [hRaw] : []), ...fpRaw, ...wafRaw];
  const target = level === 1 ? n.int(18, 23) : level === 2 ? n.int(42, 47) : n.int(66, 72);
  const pairs = INFO.flatMap((info) => INFO_PATHS.map((p) => [info, p] as const));
  const infoRaw: Raw[] = n.sample(pairs, target - 2 - main.length).map(([[title, evidence], path]) => ({ title, path, evidence, cvss: 0, kind: 'info' as const, role: 'info' as const }));
  // The export lists findings by path, as the scanner crawled them.
  const all = [...main, ...infoRaw].sort((a, b) => a.path.localeCompare(b.path) || a.title.localeCompare(b.title));
  const rows: Row[] = all.map((x, i) => ({ ...x, sev: sevOf(x.cvss), id: `W-${i + 1}` }));
  const A = { id: 'A', kind: 'table' as const, title: level === 3 ? `DAST export for the ${fa.app} (evidence as captured: some URL-encoded)` : `DAST export for the ${fa.app}`, source: 'Dynamic application scanner', ordered: false,
    lines: table(['ID', 'Severity', 'Finding', 'Path', 'CVSS', 'Evidence'], rows.map((x) => [x.id, x.sev, x.title, x.path, x.cvss.toFixed(1), x.evidence])) };
  const aL = (pred: (x: Row) => boolean) => rows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const B = { id: 'B', kind: 'report' as const, title: 'Application notes', source: 'App owner', lines: [
    `The ${fa.app} is internet-facing and handles customer accounts; every finding in the export is on it.`,
    'Developers fix web findings in two-week sprints.',
    'Fixes are deployed on Thursdays after review.',
  ] };
  const regRows: string[][] = [
    ['/vendor-module/', 'Vendor component', 'Licensed; we cannot change its code. The vendor’s fix ships next quarter'],
    ['/api/v1/', 'JSON API', 'Returns JSON only; never rendered as a page'],
    ['/files/get, /download', 'File service', `A missing file returns 200 with the ${fa.nf}-byte not-found page`],
    ['WAF', 'Control', 'In front of the whole site; blocks attack patterns with a 403 “Request blocked by WAF” page; virtual patches on request'],
    ['Scanner allow-list', 'Process', 'The DAST scanner can be allow-listed past the WAF for a retest, on request'],
    ['DAST retest', 'Process', 'Targeted retest of single findings against the deployed version, on request'],
    ['Risk exceptions', 'Policy', 'Need a documented exception approved by the CISO'],
    ['/static/', 'CDN', 'Static files served by the CDN'],
    ['Bug bounty', 'Program', 'Opens next year; out of scope for this scan'],
  ];
  const R = referenceExhibit({ id: 'C', title: 'AppSec register: components, controls and processes', source: 'Application security team', columns: ['Item', 'Type', 'Note'], rows: regRows });
  const RI = R.id;
  const rL = (item: string) => { const j = regRows.findIndex((x) => x[0] === item); return j < 0 ? [] : [j + 3]; };
  const tag = { topic: 'webapp' as const };
  const tasks: Task[] = [];
  const pickOpts = (key: Opt, others: Opt[], must: string[] = []) => o.shuffle([key, ...others.filter((x) => must.includes(x.id)), ...o.shuffle(others.filter((x) => !must.includes(x.id)))].slice(0, nOpts));
  const fpRowsAll = rows.filter((x) => x.role === 'fp');
  const wafRow = rows.find((x) => x.role === 'waf');
  const H = kind === 'plain' ? rows.find((x) => x.role === 'real' && x.kind === fa.extra && x.path === F[fa.extra].path)! : benign ? fpRowsAll[0] : wafRow!;
  const real = rows.filter((x) => x.role === 'real' && x !== H);
  const fpRows = fpRowsAll.filter((x) => x !== H);
  const vRow = real.find((x) => x.path.startsWith('/vendor-module'))!;
  const regFor = (x: Row) => (x.kind === 'fp-frame' ? rL('/api/v1/') : x.kind === 'fp-trav' ? rL('/files/get, /download') : []);

  // 1. the headline finding (anchor)
  const vKey: VKey = benign ? 'fp' : gapK ? 'unknown' : 'confirmed';
  const hWhyFp = H.role === 'fp' ? FPS[H.kind as Fp].why : '';
  const vWhy: Record<VKey, string> = {
    confirmed: vKey === 'confirmed' ? `Correct: ${H.id}’s evidence (${H.evidence}) shows the attack worked.` : benign ? `${H.id}’s evidence shows the attack failed: ${hWhyFp}.` : `${H.id}’s probe got the WAF block page, so nothing shows the attack worked.`,
    fp: vKey === 'fp' ? `Correct (BN-1): ${hWhyFp}.` : gapK ? `A block page does not show the app is safe; the probe never reached it (AN-1).` : `${H.id}’s evidence shows the attack succeeded.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): ${H.id} got the WAF’s 403 block page, so the app behind it was never tested.` : `${H.id}’s probe reached the app, and its evidence decides it.`,
    title: 'Titles and scores are the scanner’s guess; the evidence decides.',
    waf: 'A WAF is a compensating control, not a fix, and attackers can often get past it.',
    every: 'Scanners flag patterns; each finding stands or falls on its evidence.',
  };
  const vPl = benign ? ['v-title', 'v-every'] : gapK ? ['v-fp', 'v-waf'] : ['v-fp', 'v-title'];
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', RI], concept: benign ? 'vuln-false-positive' : gapK ? 'collection-gap' : 'web-remediation', rules: benign ? ['BN-1'] : gapK ? ['AN-1', 'AN-2'] : ['VM-1'],
    prompt: `The scanner’s summary leads with ${H.id} (${H.title}, ${H.sev}). How should ${H.id} be recorded?`,
    options: pickOpts({ id: `v-${vKey}`, text: VERDICT[vKey], why: vWhy[vKey] }, (Object.keys(VERDICT) as VKey[]).filter((k) => k !== vKey).map((k) => ({ id: `v-${k}`, text: VERDICT[k], why: vWhy[k] })), vPl), correct: `v-${vKey}`,
    reason: benign ? `${H.id}’s evidence shows the attack did not work: ${hWhyFp}. Record it as a false positive with that reason.`
      : gapK ? `${H.id}’s probe got the WAF’s 403 block page (Exhibit ${RI}), so the application behind the WAF was never tested: the finding is unconfirmed until a retest past the WAF.`
        : `${H.id}’s evidence shows the attack worked (${H.evidence}), so it is a real finding to fix.`,
    takeaway: 'Record a finding by its evidence, not its title or score.',
    hints: [`Read ${H.id}’s evidence column.`, `Does Exhibit ${RI} explain what that evidence means?`],
    evidence: [ev('A', [aL((x) => x === H)[0]]), ...(benign && regFor(H).length ? [ev(RI, regFor(H))] : gapK ? [ev(RI, rL('WAF'))] : [])],
    plausible: vPl }, o));

  // 2. the WAF-blocked probe: unconfirmed, retest past the WAF (the L3 gap when it is the headline)
  if (wafRow) {
    const W: Opt[] = [
      { id: 'wf-retest', text: 'Unconfirmed: retest with the scanner allow-listed past the WAF', why: `Correct${gapK ? ' (AN-2)' : ''}: the block page shows only that the WAF stopped this probe. Exhibit ${RI} says the scanner can be allow-listed past the WAF, and that retest decides it.` },
      { id: 'wf-fp', text: 'Close it as a false positive, since no database error came back', why: 'No database error came back because the request never reached the application; absence of evidence is not a clean result.' },
      { id: 'wf-fixed', text: 'Close it: the WAF in front of the site already fixes the injection', why: 'A WAF is a compensating control that attackers can often bypass with encoding; it does not remove the flaw in the code.' },
      { id: 'wf-confirmed', text: 'Record it as a confirmed critical injection and fix it first', why: 'Nothing in the evidence shows the injection works; confirm it before ranking it against proven findings.' },
      { id: 'wf-prod', text: 'Turn the WAF off for an hour and rerun the whole scan against it', why: 'That exposes the whole site; the allow-list exists to test past the WAF safely.' },
      { id: 'wf-manual', text: 'Ask the developers whether the query behind that page is safe', why: 'A developer’s opinion is not evidence; a retest is.' },
    ];
    tasks.push(single({ ...tag, id: 'waf', exhibitRefs: ['A', RI], concept: gapK ? 'collection-gap' : 'vuln-false-positive', ...(gapK ? { rules: ['AN-1', 'AN-2'] } : {}),
      prompt: `${wafRow.id}’s probe only got a 403 page back. How should ${wafRow.id} be handled?`,
      options: pickOpts(W[0], W.slice(1), ['wf-fp', 'wf-fixed']), correct: 'wf-retest',
      reason: `A WAF block page proves the WAF saw an attack pattern, not that the application is safe or vulnerable. The finding is unconfirmed: allow-list the scanner past the WAF (Exhibit ${RI}) and decide on that evidence. The WAF stays a compensating control, not the fix.`,
      takeaway: 'Blocked is not the same as not vulnerable: retest past the WAF.',
      hints: ['Did the probe reach the application at all?', `What does Exhibit ${RI} offer for retests?`],
      evidence: [ev('A', aL((x) => x === wafRow)), ev(RI, [...rL('WAF'), ...rL('Scanner allow-list')])], plausible: ['wf-fp', 'wf-fixed'] }, o));
  }

  // 3. root-cause fix per real finding (one class appears twice, so there are more rows than answers)
  const fixRows = level === 3 ? real.filter((x) => x !== vRow) : real;
  tasks.push(rowsTask('dropdown', { ...tag, id: 'fixes', exhibitRefs: ['A'], concept: 'web-remediation', prompt: 'Choose the fix that removes the root cause of each of these real findings.', choices: FIXES,
    rows: fixRows.map((x) => ({ id: `f-${x.id}`, label: `${x.id}: ${x.title}`, correct: F[x.kind as Find].fix, why: `${x.id} (${x.path}): ${FIXES.find((y) => y.id === F[x.kind as Find].fix)!.text}. ${x.path === F[x.kind as Find].path2 ? `The same flaw as the other ${x.title.toLowerCase()} finding, so the same root-cause fix.` : FIX_WHY[x.kind as Find]}` })),
    reason: 'Each class of flaw has a root-cause fix in code or configuration: parameterized queries for injection, encoding for XSS, authorization checks for object access, tokens for CSRF, cookie flags, outbound allow-lists for SSRF, canonical paths for traversal and a frame-ancestors policy for clickjacking.',
    takeaway: 'Match each flaw to the fix that removes its cause.',
    hints: ['What does the evidence show the attacker controlling?', 'Input validation alone rarely fixes the root cause.'],
    evidence: [ev('A', aL((x) => fixRows.includes(x)))], plausible: ['fx-encode'] }, o));

  // 4. interim control for the vendor finding
  // A WAF can filter injection, traversal and SSRF payloads and rewrite response headers; it cannot decide object
  // ownership or add anti-CSRF tokens, so for those the compensating control is disabling the feature.
  const noWaf = vendorFind === 'idor' || vendorFind === 'csrf';
  const actText: [InterimAction, string, string][] = [
    ['compensate', noWaf ? `Disable the ${vRow.path} feature until the vendor fix ships; track it` : `WAF virtual patch for ${vRow.path}; track the fix`, noWaf ? 'Correct (VM-6): a WAF cannot check ownership or tokens, so disabling the feature is the compensating control that removes the risk now; tracking it ensures the real fix lands.' : 'Correct (VM-6): Exhibit ' + RI + ' says the WAF takes virtual patches on request; that reduces the risk now, and tracking it ensures the real fix lands.'],
    ['rescore', `Lower ${vRow.id}’s score to Low in the scanner until the vendor’s fix ships`, 'Violates VM-7: editing the score hides the risk instead of reducing it.'],
    ['wait', 'Leave it open until the vendor’s release next quarter, with no other change', 'Violates VM-8: a known, exposed flaw stays open for months.'],
    ['accept-silent', `Close ${vRow.id} as a “vendor issue” without approval, since we cannot change it`, 'Violates VM-6: Exhibit ' + RI + ' says risk acceptance needs a documented exception approved by the CISO.'],
    ['wait', `Leave ${vRow.id} open and check it again in next quarter’s scan`, 'Violates VM-8: a quarter with no control leaves a known flaw exposed.'],
    ['accept-silent', `Mark ${vRow.id} accepted and close it without an exception record`, 'Violates VM-6: acceptance needs an approved exception on record.'],
  ];
  const iv = interimVerdict(actText.map((x) => x[0]));
  const iaOpts = actText.map(([, text, why], i) => ({ id: `ia-${i}`, text, why }));
  tasks.push(single({ ...tag, id: 'interim', exhibitRefs: ['A', RI], domain: 'Vulnerability Management', concept: 'compensating-control', prompt: `${vRow.id} is in the vendor component (Exhibit ${RI}). What should happen now?`,
    options: pickOpts(iaOpts[0], iaOpts.slice(1), ['ia-1']), correct: iv.best === 'compensate' ? 'ia-0' : '?', rules: ['VM-6', 'VM-7', 'VM-8'],
    reason: `The vendor’s code cannot change until next quarter (Exhibit ${RI}), so a compensating control (${noWaf ? 'disabling the feature' : 'a WAF virtual patch'}) reduces the risk until the fix arrives, and the finding stays open and tracked (VM-6). Editing the score (VM-7), waiting (VM-8) or closing it without an approved exception (VM-6) changes only the paperwork.`,
    takeaway: 'Can’t patch yet? Compensate and track.',
    hints: ['Which option lowers the actual risk?', 'Which options only change paperwork?'],
    evidence: [ev('A', aL((x) => x === vRow)), ev(RI, rL('/vendor-module/'))], plausible: ['ia-1'] }, o));

  // 5. false positives (the headline is left out)
  const realOpts = o.shuffle(real.filter((x) => x !== vRow));
  const fpOpts: Opt[] = [
    ...fpRows.map((x) => ({ id: `p-${x.id}`, text: `${x.id}: ${x.title}`, why: `Correct: ${FPS[x.kind as Fp].why}.` })),
    ...(wafRow && wafRow !== H ? [{ id: `p-${wafRow.id}`, text: `${wafRow.id}: ${wafRow.title}`, why: `${wafRow.id} is not shown to be false: the probe only reached the WAF block page, so the result is unconfirmed until a retest with the scanner allow-listed.` }] : []),
    ...realOpts.map((x) => ({ id: `p-${x.id}`, text: `${x.id}: ${x.title}`, why: `${x.id} is real: its evidence confirms the weakness.` })),
  ].slice(0, nOpts);
  tasks.push(multi({ ...tag, id: 'falsepos', exhibitRefs: ['A', RI], concept: 'vuln-false-positive', prompt: `Apart from ${H.id}, which findings are scanner false positives? Select ${fpRows.length}.`,
    options: o.shuffle(fpOpts), correct: fpRows.map((x) => `p-${x.id}`),
    reason: `Scanners flag patterns; the evidence decides. Encoded output, a frame header missing on a JSON-only endpoint, or a traversal that got the not-found page (Exhibit ${RI}) shows the attack did not work or cannot matter. A WAF block page is different: it shows only that the WAF stopped the probe.`,
    takeaway: 'Read the evidence before trusting a finding.',
    hints: ['Did the payload come back encoded?', `What does Exhibit ${RI} say about the paths and the not-found page?`],
    evidence: [ev('A', aL((x) => fpRows.includes(x))), ev(RI, fpRows.flatMap(regFor))], plausible: fpOpts.filter((x) => !fpRows.some((y) => x.id === `p-${y.id}`)).slice(0, 2).map((x) => x.id) }, o));

  // 6. which to fix first: the highest CVSS base score among the real findings the developers can change (VM-5). A real
  // finding that ties with it is left out of the options, so exactly one is best.
  const fixable = real.filter((x) => x !== vRow).sort((a, b) => b.cvss - a.cvss);
  const first = fixable[0];
  const lower = o.shuffle(fixable.filter((x) => x.cvss < first.cvss));
  const fpTop = [...fpRows].sort((a, b) => b.cvss - a.cvss)[0];
  const infoOpts = o.shuffle(rows.filter((x) => x.role === 'info')).slice(0, 2);
  const prOpts = [first, vRow, fpTop, ...lower, ...fpRows.filter((x) => x !== fpTop), ...infoOpts].slice(0, nOpts);
  tasks.push(single({ ...tag, id: 'first', exhibitRefs: ['A', 'B', RI], concept: 'risk-prioritization', rules: ['VM-1', 'VM-5', 'VM-6'],
    prompt: `Developers can change everything except the vendor component. Leaving ${H.id} aside, which of these should they fix first?`,
    options: o.shuffle(prOpts.map((x) => ({ id: `o-${x.id}`, text: x.id, why: x === first ? `Correct: the highest-scoring real finding (${x.cvss.toFixed(1)}) the developers can change (VM-5).` : x === fpTop ? `${x.id} is a false positive, whatever its score (VM-1).` : x === vRow ? `${x.id} is in the vendor component, which the developers cannot change; it gets a compensating control instead (VM-6).` : x.role === 'fp' ? `${x.id} is a false positive (VM-1).` : x.role === 'info' ? `${x.id} is informational (CVSS 0.0), not a flaw to fix.` : `${x.id} is real but scores lower (${x.cvss.toFixed(1)}), so it comes later (VM-5).` }))),
    correct: `o-${first.id}`,
    reason: `Drop false positives (VM-1) and the vendor finding the developers cannot change (VM-6). Among the rest, all on the same internet-facing app, the highest CVSS base score goes first (VM-5): ${first.id} (${first.cvss.toFixed(1)}).`,
    takeaway: 'Drop false positives, then rank what is real.',
    hints: ['Remove the false positives first.', `Which path does Exhibit ${RI} say the developers cannot change?`],
    evidence: [ev('A', aL((x) => x === first || x === vRow)), ev('B', [1]), ev(RI, rL('/vendor-module/'))], plausible: [`o-${fpTop.id}`, `o-${vRow.id}`] }, o));

  // 7. OWASP category. Clickjacking and the cookie finding are left out (two categories are defensible for each), and so
  // are the vendor finding (Vulnerable and Outdated Components) and the first-fix key (naming it would answer that task).
  const askable = real.filter((x) => x.kind !== 'frame' && x.kind !== 'cookie' && x !== first && x !== vRow);
  const ask = askable.length ? askable[fa.ask % askable.length] : undefined;
  if (ask) {
    const cat = F[ask.kind as Find].owasp;
    const others = o.sample(OWASP.filter((x) => x !== cat), nOpts - 1);
    const wid = (c: string) => `w-${c.replace(/\W+/g, '-').toLowerCase()}`;
    tasks.push(single({ ...tag, id: 'owasp', exhibitRefs: ['A'], concept: 'web-remediation', prompt: `Which OWASP Top 10 (2021) category does ${ask.id} belong to?`,
      options: o.shuffle([cat, ...others].map((c) => ({ id: wid(c), text: c, why: c === cat ? `Correct: ${ask.title.toLowerCase()} falls under ${c}.` : `${c} does not describe ${ask.title.toLowerCase()}.` }))),
      correct: wid(cat),
      reason: `${ask.id} is ${ask.title.toLowerCase()}, listed under ${cat} in the OWASP Top 10 (2021). Knowing the category helps pick the matching control from OWASP’s guidance.`,
      takeaway: 'Injection, broken access control, misconfiguration and SSRF are core Top 10 categories.',
      hints: ['What does the attacker abuse?', 'XSS is grouped with injection since 2021.'],
      evidence: [ev('A', aL((x) => x === ask))], plausible: [wid(others[0])] }, o));
  }

  // 8. confirming the fixes
  const VF: Opt[] = [
    { id: 'v-retest', text: 'Request a DAST retest of each finding, then a full scan', why: `Correct: Exhibit ${RI} offers targeted retests against the deployed version; a full scan afterwards catches regressions.` },
    { id: 'v-trust', text: 'Close the findings based on the developers’ release notes', why: 'Release notes are claims; only a retest shows the flaw is gone.' },
    { id: 'v-wait', text: 'Wait for next year’s penetration test to check the fixes', why: 'That leaves unverified fixes, and possibly open flaws, for months.' },
    { id: 'v-waf', text: 'Check that the WAF blocked no attacks against them this week', why: 'A quiet WAF log says nothing about whether the code is fixed.' },
    { id: 'v-dev', text: 'Ask each developer to confirm their own fix in writing', why: 'A written claim is still a claim; a retest produces evidence.' },
    { id: 'v-bounty', text: 'Let the bug bounty program find anything that is left over', why: `Exhibit ${RI} says the bug bounty does not open until next year.` },
  ];
  tasks.push(single({ ...tag, id: 'verify', exhibitRefs: [RI], concept: 'web-remediation', prompt: 'The developers say the fixes are deployed. How should you confirm?',
    options: pickOpts(VF[0], VF.slice(1), ['v-waf']), correct: 'v-retest',
    reason: `Validation closes the loop: retest each finding against the deployed version (Exhibit ${RI}), then scan broadly to make sure nothing else broke.`,
    takeaway: 'Verify remediation by retesting.',
    hints: ['Which option produces evidence?', 'What could a fix break elsewhere?'],
    evidence: [ev(RI, rL('DAST retest'))], plausible: ['v-waf'] }, o));

  // Anchors first (the headline, then the WAF-blocked probe when it is in Exhibit A); at L3 only tasks that need the
  // register or a second exhibit, plus the fix dropdown, are sampled after them.
  const order = level === 1 ? ['verdict', ...(wafRow ? ['waf'] : ['interim']), 'first', 'fixes', 'falsepos', 'owasp', 'verify', 'interim']
    : level === 2 ? ['verdict', 'waf', 'interim', 'first', 'falsepos', 'fixes']
      : ['verdict', 'waf', 'first', 'interim', 'falsepos', 'fixes'];
  const ordered = [...new Set(order)].flatMap((id) => tasks.filter((x) => x.id === id));
  const ph = r.phrase;
  return {
    templateId: 'web-remed', title: ph.pick(['Web findings remediation plan', 'From DAST report to fixes', 'Which fix for which flaw?', 'Web application scan review']),
    intro: ph.pick([`The quarterly DAST scan of the ${fa.app} has finished, and its summary leads with ${H.id}.`, `Developers asked which findings are real and how to fix them, starting with ${H.id}.`, `An auditor wants a remediation plan for the web scan results; the scanner’s summary leads with ${H.id}.`]),
    context: ph.pick([`${fa.org} runs its ${fa.app} with a licensed vendor component.`, `${fa.org} puts a web application firewall in front of every public site.`, `${fa.org} fixes web findings in two-week sprints.`]),
    variant: kind, artifacts: [A, B, R], tasks: ordered,
    walkthrough: [
      { text: `${H.id}: ${benign ? 'its evidence shows the attack failed, so it is a false positive' : gapK ? 'the probe only reached the WAF block page, so it is unconfirmed until a retest past the WAF' : 'its evidence shows the attack worked, so it is real'}.`, evidenceRefs: [ev('A', aL((x) => x === H))] },
      { text: `False positives: ${fpRows.map((x) => x.id).join(', ')}.`, evidenceRefs: [ev('A', aL((x) => fpRows.includes(x)))] },
      { text: `Fix the rest at the root cause; ${vRow.id} needs a compensating control (${noWaf ? 'disable the feature' : 'a WAF virtual patch'}) until the vendor ships.`, evidenceRefs: [ev(RI, rL('/vendor-module/'))] },
      ...(wafRow ? [{ text: `${wafRow.id} only reached the WAF block page: unconfirmed, retest with the scanner allow-listed.`, evidenceRefs: [ev('A', aL((x) => x === wafRow))] }] : []),
      { text: 'Candidates lose points by trusting a finding’s title over its evidence, by closing a WAF-blocked probe as clean, or by lowering a score instead of reducing risk.' },
    ],
    meta: { falsePositives: fpRows.length, mixedFormat: level === 3, outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined,
      verdict: benign ? `${H.id} is a scanner false positive: its evidence shows the attack did not work.` : undefined },
    fingerprint: ['web-remed', kind, fa.finds.join(','), fa.extra, fa.dup, fa.fps.join(','), fa.waf ? 'waf' : ''],
  };
}

/** Root-cause fix per finding title (the remediation table an analyst applies). */
const FIX_BY_TITLE = new Map((Object.keys(F) as Find[]).map((k) => [F[k].title, FIXES.find((x) => x.id === F[k].fix)!.text]));
const OWASP_BY_TITLE = new Map((Object.keys(F) as Find[]).map((k) => [F[k].title, F[k].owasp]));

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const A = seg.artifacts.find((x) => x.id === 'A')!;
  const C = seg.artifacts.find((x) => x.id === 'C')!;
  const rows = A.lines.slice(2).map(cells).map((c) => ({ id: c[0], sev: c[1], title: c[2], path: c[3], cvss: Number(c[4]), evidence: decodeURIComponent(c[5].replace(/%(?![0-9A-F]{2})/g, '%25')) }));
  const reg = C.lines.slice(2).map(cells).filter((c) => c.length >= 3);
  const regRow = (pred: (c: string[]) => boolean) => reg.find(pred);
  const json = regRow((c) => /JSON only/.test(c[2]))?.[0];
  const nfRow = regRow((c) => /not-found page/.test(c[2]));
  const nfSize = nfRow ? /(\d+)-byte not-found page/.exec(nfRow[2])?.[1] : undefined;
  const vendorPath = regRow((c) => /cannot change its code/.test(c[2]))?.[0].replace(/\/$/, '');
  // The evidence decides: encoded output; a frame header missing on a JSON-only path; a traversal whose body is the
  // not-found page. A probe that only reached the WAF block page is unconfirmed (neither real nor false).
  const isFp = (x: (typeof rows)[number]) => /&lt;script&gt;/.test(x.evidence) || (/X-Frame-Options/.test(x.evidence) && !/iframe/.test(x.evidence) && !!json && x.path.startsWith(json))
    || (!!nfSize && new RegExp(`200 with a ${nfSize}-byte body`).test(x.evidence));
  const fpUnknown = (x: (typeof rows)[number]) => (/X-Frame-Options/.test(x.evidence) && !/iframe/.test(x.evidence) && !json) || (/-byte body/.test(x.evidence) && !nfSize);
  const isUnconf = (x: { evidence: string }) => /blocked by WAF/.test(x.evidence);
  const isInfo = (x: { sev: string }) => x.sev === 'Info';
  const real = rows.filter((x) => !isFp(x) && !isUnconf(x) && !isInfo(x) && !fpUnknown(x));
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const byId = (id: string) => rows.find((x) => x.id === id)!;
  const vt = t('verdict');
  if (vt) {
    const h = byId(/leads with (W-\d+)/.exec(vt.prompt)![1]);
    const v = isUnconf(h) ? (reg.some((c) => /blocked by WAF/.test(c[2])) ? VERDICT.unknown : null) : fpUnknown(h) ? null : isFp(h) ? VERDICT.fp : VERDICT.confirmed;
    if (!v) problems.push('verdict: the register does not explain the headline'); else keys.verdict = { ids: vt.options.filter((op) => op.text === v).map((op) => op.id) };
  }
  const fx = t('fixes');
  if (fx) keys.fixes = { rows: Object.fromEntries((fx.rows ?? []).map((row) => [row.id, choiceByLabel(fx, FIX_BY_TITLE.get(row.label.slice(row.label.indexOf(': ') + 2)) ?? '') ?? '?'])) };
  const ia = t('interim');
  if (ia) {
    if (!vendorPath) problems.push('interim: no vendor component in the register');
    const acts = ia.options.map((op) => ({ id: op.id, a: classifyInterim(op.text) }));
    if (acts.some((x) => !x.a)) problems.push('interim: an option reads as no known interim action');
    const v = interimVerdict(acts.flatMap((x) => (x.a ? [x.a as InterimAction] : [])));
    const hit = acts.filter((x) => x.a === v.best);
    if (hit.length === 1) keys.interim = { ids: [hit[0].id] }; else problems.push('interim: no single acceptable action');
  }
  const fp = t('falsepos');
  if (fp) {
    const opts = fp.options.map((op) => ({ op, r: byId(op.text.split(':')[0]) }));
    if (opts.some((x) => fpUnknown(x.r))) problems.push('falsepos: the register does not explain a finding');
    keys.falsepos = { ids: opts.filter((x) => isFp(x.r)).map((x) => x.op.id) };
  }
  const fi = t('first');
  if (fi) {
    if (!vendorPath) problems.push('first: no vendor component in the register');
    const cands = fi.options.map((op) => ({ op, r: byId(op.text) })).filter((x) => !isFp(x.r) && !isUnconf(x.r) && !isInfo(x.r) && !fpUnknown(x.r) && !(vendorPath && x.r.path.startsWith(vendorPath)));
    const top = Math.max(...cands.map((x) => x.r.cvss));
    const best = cands.filter((x) => x.r.cvss === top);
    if (best.length !== 1) problems.push('first: no single highest-scoring fixable finding');
    keys.first = { ids: best.map((x) => x.op.id) };
  }
  const ow = t('owasp');
  if (ow) { const id = /does (W-\d+) belong/.exec(ow.prompt)![1]; const cat = OWASP_BY_TITLE.get(byId(id).title); keys.owasp = { ids: ow.options.filter((op) => op.text === cat).map((op) => op.id) }; }
  const wf = t('waf');
  if (wf) {
    if (!rows.some(isUnconf)) problems.push('waf: no WAF-blocked finding in Exhibit A');
    if (!regRow((c) => /allow-listed past the WAF/.test(c[2]))) problems.push('waf: no scanner allow-list in the register');
    else keys.waf = { ids: wf.options.filter((op) => /^Unconfirmed: retest/.test(op.text)).map((op) => op.id) };
  }
  const ve = t('verify');
  if (ve) { if (regRow((c) => c[0] === 'DAST retest')) keys.verify = { ids: ve.options.filter((op) => /^Request a DAST retest/.test(op.text)).map((op) => op.id) }; else problems.push('verify: no retest process in the register'); }
  if (!real.length) problems.push('no real findings');
  return { keys, problems };
}

export const remediation: PbqTemplate<Facts> = {
  id: 'web-remed', version: 7, topic: 'webapp', domain: 'Vulnerability Management', name: 'Web findings: fixes, false positives and interim controls',
  concepts: ['web-remediation', 'compensating-control', 'vuln-false-positive', 'risk-prioritization', 'collection-gap'],
  variants: ['plain', 'benign', 'gap'], provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
