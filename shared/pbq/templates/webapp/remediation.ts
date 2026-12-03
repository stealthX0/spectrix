/**
 * Web app 2: remediation choices for web findings. A DAST report with evidence: choose the root-cause fix for each
 * real finding, spot scanner false positives (encoded output, frame headers on JSON), treat a probe that only reached
 * the WAF block page as unconfirmed (retest with the scanner allow-listed: the WAF is a compensating control, not a
 * fix), pick the first fix, map a finding to its OWASP category, and choose an interim control for a vendor module
 * that cannot change yet (VM rules via rules/vuln.ts).
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { classifyInterim, interimVerdict, type InterimAction } from '../../rules/vuln';
import { choiceByLabel } from '../../solverView';
import type { Streams } from '../../rng';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView } from '../../types';
import { ev, multi, rowsTask, single } from '../helpers';

type Find = 'sqli' | 'xss' | 'idor' | 'csrf' | 'cookie' | 'ssrf' | 'traversal' | 'frame';
type Fp = 'fp-xss' | 'fp-frame';
interface Spec { title: string; path: string; evidence: string; evidenceL3?: string; cvss: number; fix: string; owasp: string }
const F: Record<Find, Spec> = {
  // Real findings share titles with the scanner's false positives (SQL injection, XSS, clickjacking): the evidence, not
  // the title, decides.
  sqli: { title: 'SQL injection', path: '/login', evidence: "POST username=admin'-- → 302 to /dashboard without a password", evidenceL3: 'POST username=admin%27-- → 302 to /dashboard without a password', cvss: 9.8, fix: 'fx-param', owasp: 'Injection' },
  xss: { title: 'Reflected cross-site scripting', path: '/search', evidence: 'q=<script>alert(1)</script> is returned unencoded in the page', evidenceL3: 'q=%3Cscript%3Ealert(1)%3C/script%3E is returned unencoded as <script>alert(1)</script>', cvss: 6.1, fix: 'fx-encode', owasp: 'Injection' },
  idor: { title: 'Insecure direct object reference', path: '/api/orders/10452', evidence: 'User B requesting order 10452 receives user A’s order', cvss: 6.5, fix: 'fx-authz', owasp: 'Broken Access Control' },
  csrf: { title: 'Cross-site request forgery', path: '/account/email', evidence: 'State-changing POST has no anti-CSRF token; a cross-site form changes the email', cvss: 6.5, fix: 'fx-csrf', owasp: 'Broken Access Control' },
  cookie: { title: 'Session cookie without protective flags', path: '/', evidence: 'Set-Cookie: session=…; Path=/ (no Secure, no HttpOnly)', cvss: 4.3, fix: 'fx-flags', owasp: 'Security Misconfiguration' },
  ssrf: { title: 'Server-side request forgery', path: '/fetch', evidence: 'url=http://10.0.0.1/admin returns the internal admin page', evidenceL3: 'url=http%3A%2F%2F10.0.0.1%2Fadmin returns the internal admin page', cvss: 8.6, fix: 'fx-allow', owasp: 'Server-Side Request Forgery' },
  frame: { title: 'Clickjacking: frame protection missing', path: '/account/settings', evidence: 'The account settings page loads inside a cross-site iframe; no X-Frame-Options or CSP frame-ancestors', cvss: 4.3, fix: 'fx-frame', owasp: 'Insecure Design' },
  traversal: { title: 'Path traversal', path: '/download', evidence: 'file=../../etc/passwd returns lines starting root:x:0:0', evidenceL3: 'file=..%2F..%2Fetc%2Fpasswd returns lines starting root:x:0:0', cvss: 7.5, fix: 'fx-canon', owasp: 'Broken Access Control' },
};
const FIXES = [
  { id: 'fx-param', text: 'Parameterized queries' }, { id: 'fx-encode', text: 'Context-aware output encoding' }, { id: 'fx-authz', text: 'Server-side authorization check per object' },
  { id: 'fx-csrf', text: 'Anti-CSRF tokens and SameSite cookies' }, { id: 'fx-flags', text: 'Set the Secure and HttpOnly flags' }, { id: 'fx-allow', text: 'Allow-list outbound destinations' }, { id: 'fx-canon', text: 'Canonicalize paths and allow-list files' },
  { id: 'fx-frame', text: 'Send CSP frame-ancestors (or X-Frame-Options)' },
];
const FPS: Record<Fp, { title: string; path: string; evidence: string; cvss: number; why: string }> = {
  'fp-xss': { title: 'Reflected cross-site scripting', path: '/help', evidence: 'q=<script> is returned as &lt;script&gt; (HTML-encoded)', cvss: 6.1, why: 'the payload comes back encoded, so the browser shows it as text' },
  'fp-frame': { title: 'Clickjacking: frame protection missing', path: '/api/v1/status', evidence: 'No X-Frame-Options on a JSON-only status endpoint', cvss: 4.3, why: 'a JSON endpoint renders no page that could be framed' },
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
  frame: 'The browser refuses to render the page inside another site’s frame.',
};
const OWASP = ['Injection', 'Broken Access Control', 'Security Misconfiguration', 'Server-Side Request Forgery', 'Insecure Design', 'Cryptographic Failures'];

interface Facts { finds: Find[]; fps: Fp[]; waf: boolean; vendor: number; ask: number; level: Level; org: string; app: string }

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const finds = f.sample<Find>(['sqli', 'xss', 'idor', 'csrf', 'cookie', 'ssrf', 'traversal', 'frame'], 4);
  return { finds, fps: f.sample<Fp>(['fp-xss', 'fp-frame'], Math.min(2, Math.max(1, f.int(k.falsePositives[0], k.falsePositives[1])))), waf: f.int(0, 1) === 1, vendor: f.int(0, 3), ask: f.int(0, 3), level, org: core?.org ?? f.pick(['Meridian Retail Group', 'Pinecrest University', 'Calder Freight', 'Brightwater Credit Union']), app: f.pick(['customer portal', 'partner portal', 'booking site']) };
}

interface Row { id: string; title: string; path: string; evidence: string; cvss: number; kind: Find | Fp | 'waf' }

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const o = r.order;
  const vendorFind = fa.finds[fa.vendor];
  const rowsRaw: Omit<Row, 'id'>[] = [
    ...fa.finds.map((x) => ({ title: F[x].title, path: (x === vendorFind ? '/vendor-module' : '') + F[x].path, evidence: level === 3 && F[x].evidenceL3 ? F[x].evidenceL3! : F[x].evidence, cvss: F[x].cvss, kind: x as Find | Fp })),
    ...fa.fps.map((x) => ({ title: FPS[x].title, path: FPS[x].path, evidence: FPS[x].evidence, cvss: FPS[x].cvss, kind: x as Find | Fp })),
    ...(fa.waf ? [{ ...WAF, kind: 'waf' as const }] : []),
  ];
  const rows: Row[] = o.shuffle(rowsRaw).map((x, i) => ({ ...x, id: `W-${i + 1}` }));
  const A = { id: 'A', kind: 'table' as const, title: level === 3 ? `DAST findings for the ${fa.app} (evidence as captured: some URL-encoded)` : `DAST findings for the ${fa.app}`, source: 'Dynamic application scanner', ordered: false,
    lines: table(['ID', 'Finding', 'Path', 'CVSS', 'Evidence'], rows.map((x) => [x.id, x.title, x.path, x.cvss.toFixed(1), x.evidence])) };
  const B = { id: 'B', kind: 'report' as const, title: 'Application notes', source: 'App owner', lines: [
    `The ${fa.app} is internet-facing and handles customer accounts.`,
    'Everything under /vendor-module is a licensed vendor component.',
    'The vendor will not ship a fix until next quarter; we cannot change its code.',
    'A web application firewall sits in front of the whole site.',
  ] };
  const aL = (pred: (x: Row) => boolean) => rows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const tag = { topic: 'webapp' as const };
  const tasks = [];
  const real = rows.filter((x) => fa.finds.includes(x.kind as Find));
  const fpRows = rows.filter((x) => fa.fps.includes(x.kind as Fp));
  const wafRow = rows.find((x) => x.kind === 'waf');

  tasks.push(rowsTask('dropdown', { ...tag, id: 'fixes', exhibitRefs: ['A'], concept: 'web-remediation', prompt: 'Choose the fix that removes the root cause of each real finding.', choices: FIXES,
    rows: real.map((x) => ({ id: `f-${x.id}`, label: `${x.id}: ${x.title}`, correct: F[x.kind as Find].fix, why: `${x.title}: ${FIXES.find((y) => y.id === F[x.kind as Find].fix)!.text}. ${FIX_WHY[x.kind as Find]}` })),
    reason: 'Each class of flaw has a root-cause fix in code or configuration: parameterized queries for injection, encoding for XSS, authorization checks for object access, tokens for CSRF, cookie flags, outbound allow-lists for SSRF and canonical paths for traversal.',
    takeaway: 'Match each flaw to the fix that removes its cause.',
    hints: ['What does the evidence show the attacker controlling?', 'Input validation alone rarely fixes the root cause.'],
    evidence: [ev('A', aL((x) => real.includes(x)))], plausible: ['fx-encode'] }, o));

  const vRow = rows.find((x) => x.kind === vendorFind)!;
  const acts: InterimAction[] = ['compensate', 'rescore', 'wait', 'accept-silent'];
  const v = interimVerdict(acts);
  // A WAF can filter injection, traversal and SSRF payloads and rewrite response headers; it cannot decide object
  // ownership or add anti-CSRF tokens, so for those the compensating control is disabling the feature.
  const noWaf = vendorFind === 'idor' || vendorFind === 'csrf';
  const actText: Record<InterimAction, string> = { compensate: noWaf ? `Disable the ${vRow.path} feature until the vendor fix ships; track it` : `WAF virtual patch for ${vRow.path}; track the fix`, rescore: `Lower ${vRow.id}’s score to Low until the vendor ships`, wait: 'Leave it open until the vendor’s release next quarter arrives', 'accept-silent': `Close ${vRow.id} as “vendor issue” without approval` };
  const actWhy: Record<InterimAction, string> = { compensate: noWaf ? 'Correct: a WAF cannot check ownership or tokens, so disabling the feature is the compensating control that removes the risk now; tracking it ensures the real fix lands (VM-6).' : 'Correct: a virtual patch reduces the risk now, and tracking it ensures the real fix lands (VM-6).', rescore: 'Violates VM-7: editing the score hides the risk instead of reducing it.', wait: 'Violates VM-8: a known, exposed flaw stays open for months.', 'accept-silent': 'Violates VM-6: risk acceptance needs a documented, approved exception.' };
  tasks.push(single({ ...tag, id: 'interim', exhibitRefs: ['A', 'B'], domain: 'Vulnerability Management', concept: 'compensating-control', prompt: `${vRow.id} is in the vendor module, which cannot be patched until next quarter. What should happen now?`,
    options: acts.map((a) => ({ id: `ia-${a}`, text: actText[a], why: actWhy[a] })), correct: `ia-${v.best}`, rules: ['VM-6', 'VM-7', 'VM-8'],
    reason: 'When the code cannot be fixed yet, a compensating control (a virtual patch on the web application firewall, or disabling the feature) reduces risk until the vendor fix arrives; the finding stays open and tracked (VM-6). Editing the score (VM-7), waiting (VM-8) or closing it without an approved exception (VM-6) changes only the paperwork.',
    takeaway: 'Can’t patch yet? Compensate and track.',
    hints: ['Which option lowers the actual risk?', 'Which options only change paperwork?'],
    evidence: [ev('A', aL((x) => x === vRow)), ev('B', [2, 3, 4])], plausible: ['ia-rescore'] }, o));

  tasks.push(multi({ ...tag, id: 'falsepos', exhibitRefs: ['A'], concept: 'vuln-false-positive', prompt: `Which findings are scanner false positives? Select ${fpRows.length}.`,
    options: [
      ...fpRows.map((x) => ({ id: `p-${x.id}`, text: `${x.id}: ${x.title}`, why: `Correct: ${FPS[x.kind as Fp].why}.` })),
      ...(wafRow ? [{ id: `p-${wafRow.id}`, text: `${wafRow.id}: ${wafRow.title}`, why: `${wafRow.id} is not shown to be false: the probe only reached the WAF block page, so the result is unconfirmed until a retest with the scanner allow-listed.` }] : []),
      ...real.slice(0, Math.max(2, 5 - fpRows.length - (wafRow ? 1 : 0))).map((x) => ({ id: `p-${x.id}`, text: `${x.id}: ${x.title}`, why: `${x.id} is real: its evidence confirms the weakness (${x.evidence}).` })),
    ], correct: fpRows.map((x) => `p-${x.id}`),
    reason: `Scanners flag patterns; the evidence decides. Encoded output or a missing frame header on a JSON endpoint shows the attack did not work or cannot matter.${wafRow ? ' A WAF block page is different: it shows only that the WAF stopped the probe, not that the application is safe.' : ''}`,
    takeaway: 'Read the evidence before trusting a finding.',
    hints: ['Did the payload come back encoded?', 'Could that endpoint ever be shown inside a frame?'],
    evidence: [ev('A', aL((x) => fpRows.includes(x)))], plausible: real.filter((x) => x.kind === 'xss' || x.kind === 'sqli').map((x) => `p-${x.id}`).slice(0, 1) }, o));

  if (wafRow) {
    tasks.push(single({ ...tag, id: 'waf', exhibitRefs: ['A', 'B'], concept: 'vuln-false-positive', prompt: `The scanner’s probe for ${wafRow.id} got the WAF block page. How should ${wafRow.id} be handled?`,
      options: [
        { id: 'wf-retest', text: 'Unconfirmed: retest with the scanner allow-listed past the WAF', why: `Correct: the block page shows only that the WAF stopped this probe. The application behind it was never tested, so ${wafRow.id} stays open until a retest that bypasses the WAF shows whether the injection is real.` },
        { id: 'wf-fp', text: 'Close it as a false positive: the response shows no database error', why: 'No database error came back because the request never reached the application; absence of evidence is not a clean result.' },
        { id: 'wf-fixed', text: 'Close it: the WAF already fixes the injection', why: 'A WAF is a compensating control that attackers can often bypass with encoding; it does not remove the flaw in the code.' },
        { id: 'wf-confirmed', text: 'Record it as a confirmed critical injection and fix it first', why: 'Nothing in the evidence shows the injection works; confirm it before ranking it against proven findings.' },
      ], correct: 'wf-retest',
      reason: 'A WAF block page proves the WAF saw an attack pattern, not that the application is safe or vulnerable. The finding is unconfirmed: retest with the scanner allow-listed (or from inside the WAF) and decide on that evidence. The WAF stays a compensating control, not the fix.',
      takeaway: 'Blocked is not the same as not vulnerable: retest past the WAF.',
      hints: ['Did the probe reach the application at all?', 'Is a WAF a fix or a compensating control?'],
      evidence: [ev('A', aL((x) => x === wafRow)), ev('B', [4])], plausible: ['wf-fp'] }, o));
  }

  // Same app, same exposure and criticality, so VM-5 decides: highest CVSS base score among the real findings the
  // developers can change. A real finding that ties with it is left out of the options, so exactly one is best.
  const fixable = real.filter((x) => x !== vRow).sort((a, b) => b.cvss - a.cvss);
  const first = fixable[0];
  const fpTop = [...fpRows].sort((a, b) => b.cvss - a.cvss)[0];
  const prOpts = [first, vRow, ...fixable.slice(1).filter((x) => x.cvss < first.cvss).slice(0, 1), fpTop];
  tasks.push(single({ ...tag, id: 'first', exhibitRefs: ['A', 'B'], concept: 'risk-prioritization', rules: ['VM-1', 'VM-5', 'VM-6'],
    prompt: 'Your developers can change everything except /vendor-module. All findings are on the same internet-facing app. Which finding should they fix first?',
    options: prOpts.map((x) => ({ id: `o-${x.id}`, text: x.id, why: x === first ? `Correct: the highest-scoring real finding (${x.cvss.toFixed(1)}) the developers can change (VM-5).` : x === fpTop ? `${x.id} is a false positive, whatever its score (VM-1).` : x === vRow ? `${x.id} is in the vendor module, which the developers cannot change; it gets a compensating control instead (VM-6).` : `${x.id} is real but scores lower (${x.cvss.toFixed(1)}), so it comes later (VM-5).` })),
    correct: `o-${first.id}`,
    reason: `Drop false positives (VM-1)${wafRow ? `, the unconfirmed ${wafRow.id}` : ''} and the vendor finding the developers cannot change (VM-6). Among the rest, all on the same internet-facing app, the highest CVSS base score goes first (VM-5): ${first.id} (${first.cvss.toFixed(1)}).`,
    takeaway: 'Drop false positives, then rank what is real.',
    hints: ['Remove the false positives first.', 'Then compare scores.'],
    evidence: [ev('A', aL((x) => x === first || x === wafRow))], plausible: [`o-${fpTop.id}`] }, o));

  // Clickjacking is left out: OWASP 2021 maps CWE-1021 to Insecure Design, but A05's text also names missing security
  // headers, so two categories are defensible. For the cookie finding, Cryptographic Failures (cleartext transmission)
  // is arguable, so it is not offered as a distractor.
  // Not the finding the prioritization task keys as first: naming it here would answer that task.
  const askable = real.filter((x) => x.kind !== 'frame' && x !== first);
  const ask = askable[fa.ask % askable.length];
  const cat = F[ask.kind as Find].owasp;
  const others = o.sample(OWASP.filter((x) => x !== cat && !(ask.kind === 'cookie' && x === 'Cryptographic Failures')), 3);
  tasks.push(single({ ...tag, id: 'owasp', exhibitRefs: ['A'], concept: 'web-remediation', prompt: `Which OWASP Top 10 (2021) category does ${ask.id} belong to?`,
    options: [cat, ...others].map((c) => ({ id: `w-${c.replace(/\W+/g, '-').toLowerCase()}`, text: c, why: c === cat ? `Correct: ${ask.title.toLowerCase()} falls under ${c}.` : `${c} does not describe ${ask.title.toLowerCase()}.` })),
    correct: `w-${cat.replace(/\W+/g, '-').toLowerCase()}`,
    reason: `${ask.title} is listed under ${cat} in the OWASP Top 10 (2021). Knowing the category helps pick the matching control from OWASP’s guidance.`,
    takeaway: 'Injection, broken access control, misconfiguration and SSRF are core Top 10 categories.',
    hints: ['What does the attacker abuse?', 'XSS is grouped with injection since 2021.'],
    evidence: [ev('A', aL((x) => x === ask))], plausible: [`w-${others[0].replace(/\W+/g, '-').toLowerCase()}`] }, o));

  tasks.push(single({ ...tag, id: 'verify', exhibitRefs: ['A'], concept: 'web-remediation', prompt: 'The developers say the fixes are deployed. How should you confirm?',
    options: [
      { id: 'v-retest', text: 'Retest each finding, then run a full scan', why: 'Correct: a targeted retest proves each fix and a full scan catches regressions.' },
      { id: 'v-trust', text: 'Close the findings based on the release notes', why: 'Release notes are claims; only a retest shows the flaw is gone.' },
      { id: 'v-wait', text: 'Wait for next year’s penetration test', why: 'That leaves unverified fixes, and possibly open flaws, for months.' },
      { id: 'v-waf', text: 'Check that the WAF blocked no attacks this week', why: 'A quiet WAF log says nothing about whether the code is fixed.' },
    ], correct: 'v-retest',
    reason: 'Validation closes the loop: reproduce each finding against the fixed version, then scan broadly to make sure nothing else broke.',
    takeaway: 'Verify remediation by retesting.',
    hints: ['Which option produces evidence?', 'What could a fix break elsewhere?'],
    evidence: [ev('A', aL((x) => real.includes(x)))], plausible: ['v-waf'] }, o));

  // The WAF task is an anchor (always shown) whenever the WAF-blocked finding is in Exhibit A.
  const wi = tasks.findIndex((t) => t.id === 'waf');
  if (wi > 1) tasks.splice(1, 0, ...tasks.splice(wi, 1));

  const ph = r.phrase;
  return {
    templateId: 'web-remed', title: ph.pick(['Web findings remediation plan', 'From DAST report to fixes', 'Which fix for which flaw?', 'Web application scan review']),
    intro: ph.pick([`The quarterly DAST scan of the ${fa.app} has finished.`, 'Developers asked which findings are real and how to fix them.', 'An auditor wants a remediation plan for the web scan results.', `A penetration test of the ${fa.app} is due, so the scan results need cleaning up first.`]),
    context: ph.pick([`${fa.org} runs its ${fa.app} with a licensed vendor module.`, `${fa.org} puts a web application firewall in front of every public site.`, `${fa.org} fixes web findings in two-week sprints.`]),
    variant: `vendor-${vendorFind}`, artifacts: [A, B], tasks,
    walkthrough: [
      { text: 'Read the evidence of every finding: did the attack actually work?', evidenceRefs: [ev('A', aL(() => true))] },
      { text: `False positives: ${fpRows.map((x) => x.id).join(', ')}.`, evidenceRefs: [ev('A', aL((x) => fpRows.includes(x)))] },
      { text: `Fix the rest at the root cause; ${vRow.id} needs a compensating control (${noWaf ? 'disable the feature' : 'a WAF virtual patch'}) until the vendor ships.`, evidenceRefs: [ev('B', [2, 3])] },
      ...(wafRow ? [{ text: `${wafRow.id} only reached the WAF block page: unconfirmed, retest with the scanner allow-listed.`, evidenceRefs: [ev('A', aL((x) => x === wafRow))] }] : []),
      { text: 'Candidates lose points by trusting a finding’s title over its evidence, by closing a WAF-blocked probe as clean, or by lowering a score instead of reducing risk.' },
    ],
    meta: { falsePositives: fpRows.length, mixedFormat: level === 3 },
    fingerprint: ['web-remed', fa.finds.join(','), fa.fps.join(','), fa.waf ? 'waf' : '', vendorFind],
  };
}

/** Root-cause fix per finding title (the remediation table an analyst applies). */
const FIX_BY_TITLE = new Map((Object.keys(F) as Find[]).map((k) => [F[k].title, FIXES.find((x) => x.id === F[k].fix)!.text]));
const OWASP_BY_TITLE = new Map((Object.keys(F) as Find[]).map((k) => [F[k].title, F[k].owasp]));

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const [A, B] = seg.artifacts;
  const rows = A.lines.slice(2).map(cells).map((c) => ({ id: c[0], title: c[1], path: c[2], cvss: Number(c[3]), evidence: decodeURIComponent(c[4].replace(/%(?![0-9A-F]{2})/g, '%25')) }));
  // The evidence decides: encoded output, or a frame header missing on a JSON-only endpoint. A probe that only reached
  // the WAF block page is unconfirmed (neither real nor false).
  const isFp = (x: { evidence: string }) => /&lt;script&gt;/.test(x.evidence) || (/X-Frame-Options/.test(x.evidence) && /JSON/.test(x.evidence));
  const isUnconf = (x: { evidence: string }) => /blocked by WAF/.test(x.evidence);
  const vendorPath = /under (\/\S+) is a licensed vendor component/.exec(B.lines.join('\n'))?.[1] ?? '/vendor-module';
  const real = rows.filter((x) => !isFp(x) && !isUnconf(x));
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const fx = t('fixes');
  if (fx) keys.fixes = { rows: Object.fromEntries((fx.rows ?? []).map((row) => [row.id, choiceByLabel(fx, FIX_BY_TITLE.get(row.label.slice(row.label.indexOf(': ') + 2)) ?? '') ?? '?'])) };
  const ia = t('interim');
  if (ia) {
    const acts = ia.options.map((op) => ({ id: op.id, a: classifyInterim(op.text) }));
    if (acts.some((x) => !x.a)) problems.push('interim: an option reads as no known interim action');
    const v = interimVerdict(acts.map((x) => x.a as InterimAction));
    keys.interim = { ids: v.best ? acts.filter((x) => x.a === v.best).map((x) => x.id) : [] };
  }
  const fp = t('falsepos'); if (fp) keys.falsepos = { ids: fp.options.filter((op) => { const r = rows.find((x) => x.id === op.text.split(':')[0])!; return isFp(r); }).map((op) => op.id) };
  const fi = t('first');
  if (fi) {
    const cands = fi.options.map((op) => ({ op, r: rows.find((x) => x.id === op.text)! })).filter((x) => !isFp(x.r) && !isUnconf(x.r) && !x.r.path.startsWith(vendorPath));
    const top = Math.max(...cands.map((x) => x.r.cvss));
    const best = cands.filter((x) => x.r.cvss === top);
    if (best.length !== 1) problems.push('first: no single highest-scoring fixable finding');
    keys.first = { ids: best.map((x) => x.op.id) };
  }
  const ow = t('owasp');
  if (ow) { const id = /does (W-\d+) belong/.exec(ow.prompt)![1]; const cat = OWASP_BY_TITLE.get(rows.find((x) => x.id === id)!.title); keys.owasp = { ids: ow.options.filter((op) => op.text === cat).map((op) => op.id) }; }
  const wf = t('waf');
  if (wf) {
    if (!rows.some(isUnconf)) problems.push('waf: no WAF-blocked finding in Exhibit A');
    keys.waf = { ids: wf.options.filter((op) => /^Unconfirmed: retest/.test(op.text)).map((op) => op.id) };
  }
  const ve = t('verify'); if (ve) keys.verify = { ids: ve.options.filter((op) => /^Retest each finding/.test(op.text)).map((op) => op.id) };
  if (!real.length) problems.push('no real findings');
  return { keys, problems };
}

export const remediation: PbqTemplate<Facts> = {
  id: 'web-remed', version: 6, topic: 'webapp', domain: 'Vulnerability Management', name: 'Web findings: fixes, false positives and interim controls',
  concepts: ['web-remediation', 'compensating-control', 'vuln-false-positive', 'risk-prioritization'],
  variants: ['vendor-sqli', 'vendor-xss', 'vendor-idor', 'vendor-csrf', 'vendor-cookie', 'vendor-ssrf', 'vendor-traversal', 'vendor-frame'], provides: [], accepts: [],
  drawFacts, build, solve,
};
