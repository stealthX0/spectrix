/**
 * Web app 1: Apache/nginx combined log with SQLi, XSS and traversal attempts; status code and response size against a
 * baseline decide success; remediation vs compensating control.
 */
import { DIFFICULTY, LEGACY_LOG_CAP } from '../../difficulty';
import { combinedLine, cells } from '../../engines/log';
import { DOC_NETS, PRIVATE_NETS } from '../../engines/pools';
import { drawBaseTime, parseClf, SEC } from '../../engines/time';
import type { Streams } from '../../rng';
import { joinList, table } from '../../text';
import { choiceByLabel } from '../../solverView';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView } from '../../types';
import { ev, multi, rowsTask, single, type Opt } from '../helpers';

const enc = (s: string) => s.replace(/%/g, '%25').replace(/ /g, '%20').replace(/'/g, '%27').replace(/"/g, '%22').replace(/</g, '%3C').replace(/>/g, '%3E');
const dec = (s: string) => { try { return decodeURIComponent(s); } catch { return s; } };
type Kind = 'normal' | 'sqli-ok' | 'sqli-err' | 'sqli-waf' | 'xss' | 'xss-waf' | 'trav' | 'fp-search' | 'scanner';
interface Req { t: number; seq: number; ip: string; path: string; status: number; size: number; kind: Kind; ua: string }
interface Facts { attacker: string; attacker2: string; scanner: string; users: string[]; base: number; travOk: boolean; errSize: number; prodSize: [number, number]; nScanner: number; offset: number; site: string; org: string; level: Level }

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const [n1, n2, n3] = f.shuffle(DOC_NETS);
  const net = core ? core.internalNet.replace(/\.0\/24$/, '') : f.pick(PRIVATE_NETS);
  const lo = f.int(46, 52) * 100;
  return {
    attacker: core?.actorIp ?? `${n1}.${f.int(2, 254)}`, attacker2: core?.actorIp2 ?? `${n2}.${f.int(2, 254)}`, scanner: `${net}.${f.int(200, 250)}`,
    users: [`${n3}.${f.int(2, 80)}`, `${n3}.${f.int(81, 160)}`, `${n3}.${f.int(161, 254)}`], base: core?.baseTime ?? drawBaseTime(f), travOk: f.chance(0.5),
    errSize: f.int(1180, 1320), prodSize: [lo, lo + f.int(3, 6) * 100], nScanner: f.int(k.falsePositives[0], k.falsePositives[1]), offset: level === 3 ? f.pick([120, 60, -300]) : 0,
    site: core ? `shop.${core.domain}` : f.pick(['shop.example.com', 'portal.example.org', 'store.example.net']), org: core?.org ?? f.pick(['Meridian Retail Group', 'Arcadia Software', 'Calder Freight']), level,
  };
}

const UA_B = ['Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)', 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X)'];

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const reqs: Req[] = [];
  let seq = 0;
  // One browser per client address (a real client does not switch between Windows, iPhone and Mac between requests).
  const uaOf = new Map<string, string>();
  const browser = (ip: string) => { if (!uaOf.has(ip)) uaOf.set(ip, n.pick(UA_B)); return uaOf.get(ip)!; };
  const add = (t: number, ip: string, path: string, status: number, size: number, kind: Kind, ua = browser(ip)) => reqs.push({ t, seq: seq++, ip, path, status, size, kind, ua });
  const pSize = () => n.int(fa.prodSize[0], fa.prodSize[1]);
  let t = fa.base;
  // Attack sequence (attacker 1: SQLi; attacker 2: XSS and traversal).
  add(t += 40 * SEC, fa.attacker, `/products.php?id=${enc("7'")}`, 500, n.int(560, 640), 'sqli-err', 'sqlmap/1.7.2');
  add(t += n.int(3, 8) * SEC, fa.attacker, `/products.php?id=${enc("7' OR '1'='1")}`, 403, 199, 'sqli-waf', 'sqlmap/1.7.2');
  add(t += n.int(3, 8) * SEC, fa.attacker, `/products.php?id=${enc('7 UNION SELECT username,password FROM users--')}`, 200, fa.prodSize[1] * 3 + n.int(100, 900), 'sqli-ok', 'sqlmap/1.7.2');
  let t2 = fa.base + n.int(2, 10) * 60_000;
  add(t2, fa.attacker2, `/search?q=${enc('<script>alert(1)</script>')}`, 403, 199, 'xss-waf');
  add(t2 += n.int(5, 20) * SEC, fa.attacker2, `/search?q=${enc('"><img src=x onerror=alert(1)>')}`, 200, n.int(3050, 3250), 'xss');
  add(t2 += n.int(5, 20) * SEC, fa.attacker2, `/download.php?file=${enc('../../../../etc/passwd')}`, 200, fa.travOk ? n.int(1650, 2200) : fa.errSize, 'trav');
  // A benign search containing an apostrophe (false-positive shape for SQLi rules).
  add(fa.base + n.int(-20, 30) * 60_000 + n.int(0, 59) * SEC, fa.users[0], `/search?q=${enc("o'brien hiking boots")}`, 200, n.int(3000, 3300), 'fp-search');
  for (let i = 0; i < fa.nScanner; i++) add(fa.base + n.int(-30, 30) * 60_000 + n.int(0, 59) * SEC, fa.scanner, n.pick(['/.git/config', '/admin/', '/phpinfo.php', '/backup.zip']), 404, fa.errSize, 'scanner', 'internal-vuln-scanner/4.2');
  const k = DIFFICULTY[level];
  const nNoise = Math.min(LEGACY_LOG_CAP[level] - reqs.length, Math.max(n.int(k.noise[0], k.noise[1]), 9 - reqs.length));
  for (let i = 0; i < nNoise; i++) {
    // The first noise lines come from the other customers, so every customer address a task offers is in the log.
    const u = i < 3 ? fa.users[(i + 1) % 3] : n.pick(fa.users);
    const page = n.pick(['/products.php?id=', '/', '/search?q=', '/download.php?file=']);
    if (page === '/products.php?id=') add(fa.base + n.int(-40, 40) * 60_000 + n.int(0, 59) * SEC, u, `${page}${n.int(2, 60)}`, 200, pSize(), 'normal');
    else if (page === '/search?q=') add(fa.base + n.int(-40, 40) * 60_000 + n.int(0, 59) * SEC, u, `${page}${n.pick(['tent', 'rain+jacket', 'stove', 'boots'])}`, 200, n.int(3000, 3300), 'normal');
    else if (page === '/download.php?file=') add(fa.base + n.int(-40, 40) * 60_000 + n.int(0, 59) * SEC, u, `${page}${n.pick(['manual-x2.pdf', 'catalog-2025.pdf', 'warranty.pdf'])}`, 200, n.int(180_000, 450_000), 'normal');
    else add(fa.base + n.int(-40, 40) * 60_000 + n.int(0, 59) * SEC, u, '/', 200, n.int(8200, 8600), 'normal');
  }
  reqs.sort((a, b) => a.t - b.t || a.seq - b.seq);
  // At L3 the log merges two servers: web1 logs UTC, web2 logs local time with its offset (CLF always shows the offset).
  const lines = reqs.map((q) => combinedLine(q.ip, q.t, 'GET', q.path, q.status, q.size, q.ua, fa.offset && q.seq % 2 ? fa.offset : 0));
  const A = { id: 'A', kind: 'log' as const, title: `Access log for ${fa.site}${fa.offset ? ' (web1 and web2 merged; each line shows its own UTC offset)' : ''}`, source: 'Apache/nginx combined log format', lines };
  const B = { id: 'B', kind: 'table' as const, title: 'Normal response sizes and known sources', source: 'Web team runbook', lines: [
    ...table(['Page or source', 'Normal response'], [
      ['/products.php?id=<n>', `200, ${fa.prodSize[0]}-${fa.prodSize[1]} bytes`],
      ['/search?q=<text>', '200, 3000-3300 bytes'],
      ['/download.php?file=<name>', '200, PDFs of 180000-450000 bytes'],
      ['Custom error page (missing file)', `${fa.errSize} bytes: 404 for pages, but 200 from /download.php`],
      ['WAF block page', '403, 199 bytes'],
      [`${fa.scanner}`, 'Approved internal vulnerability scanner (weekly)'],
    ]),
  ] };
  const ln = (pred: (q: Req) => boolean) => reqs.flatMap((q, i) => (pred(q) ? [i + 1] : []));
  const lineText = (q: Req) => `Line ${reqs.indexOf(q) + 1} (${q.ip})`;
  const R = (k2: Kind) => reqs.find((q) => q.kind === k2)!;
  const tag = { topic: 'webapp' as const };
  const tasks = [];

  // 1. which request returned database data
  tasks.push(single({ ...tag, id: 'sqli', exhibitRefs: ['A', 'B'], concept: 'web-status-size', prompt: 'Which request most likely returned data from the database to the attacker?',
    options: [
      { id: 'q-ok', text: lineText(R('sqli-ok')), why: `Correct: a 200 response roughly three times the normal product page size (Exhibit B) means the UNION query added rows to the page.` },
      { id: 'q-err', text: lineText(R('sqli-err')), why: 'The single quote caused a 500 error: it shows the parameter is injectable, but no data came back.' },
      { id: 'q-waf', text: lineText(R('sqli-waf')), why: 'A 403 with 199 bytes is the WAF block page, so this attempt never reached the application.' },
      { id: 'q-fp', text: lineText(R('fp-search')), why: 'This is a customer search containing an apostrophe; status and size are normal for the search page.' },
    ], correct: 'q-ok',
    reason: `Only the UNION SELECT request returned 200 with a response far larger than the normal product page range in Exhibit B. The extra bytes are the injected query results.`,
    takeaway: 'Success = expected status AND an abnormal size compared with the page baseline.',
    hints: ['Compare each response size with the normal ranges in Exhibit B.', 'A 500 or a 403 tells you something different from a large 200.'],
    evidence: [ev('A', ln((q) => q.kind === 'sqli-ok'))], plausible: ['q-err'] }, o));

  // 2. classify requests
  const choices = [{ id: 'k-sqli', text: 'SQL injection' }, { id: 'k-xss', text: 'Cross-site scripting' }, { id: 'k-trav', text: 'Directory traversal' }, { id: 'k-ok', text: 'Benign' }];
  const rowsQ = [R('sqli-waf'), R('xss'), R('trav'), R('fp-search')];
  const kc: Record<string, string> = { 'sqli-waf': 'k-sqli', xss: 'k-xss', trav: 'k-trav', 'fp-search': 'k-ok' };
  tasks.push(rowsTask('dropdown', { ...tag, id: 'classify', exhibitRefs: ['A'], concept: 'sqli', prompt: 'Classify each request from Exhibit A (payloads shown decoded).', choices,
    rows: rowsQ.map((q, i) => ({ id: `c-${i}`, label: `Line ${reqs.indexOf(q) + 1}: ${dec(q.path)}`, correct: kc[q.kind], why: q.kind === 'sqli-waf' ? 'A quote plus OR \'1\'=\'1\' is a boolean SQL injection test.' : q.kind === 'xss' ? 'An injected img tag with an onerror handler is a cross-site scripting payload.' : q.kind === 'trav' ? 'Repeated ../ sequences try to escape the web root: directory traversal.' : 'An apostrophe inside a normal product search is ordinary input, a false positive for naive SQLi rules.' })),
    reason: 'Recognize the payload family from its syntax: quotes and SQL keywords, HTML or script injection, and ../ path sequences. A lone apostrophe in a natural-language search is not an attack.',
    takeaway: 'Decode the URL first, then classify by payload syntax, not by keywords alone.',
    hints: ['Decode %27 (quote), %20 (space), %3C and %3E (angle brackets).', 'Which line contains an apostrophe but no SQL syntax?'],
    evidence: [ev('A', rowsQ.map((q) => reqs.indexOf(q) + 1))], plausible: ['k-sqli'] }, o));

  // 3. did the traversal succeed?
  const tr = R('trav');
  tasks.push(single({ ...tag, id: 'trav', exhibitRefs: ['A', 'B'], concept: 'traversal', prompt: `Did the directory traversal on line ${reqs.indexOf(tr) + 1} succeed?`,
    options: [
      { id: 't-yes', text: 'Yes: a 200 with a small file size unlike any normal PDF', why: fa.travOk ? `Correct: ${tr.size} bytes is neither a PDF (180000+) nor the ${fa.errSize}-byte error page, consistent with /etc/passwd.` : `The ${tr.size}-byte response is exactly the custom error page size in Exhibit B.` },
      { id: 't-no', text: 'No: the response is exactly the custom error page size', why: fa.travOk ? `The error page is ${fa.errSize} bytes; this response is ${tr.size} bytes.` : `Correct: the 200 status hides the custom error page (${fa.errSize} bytes), so no file was returned.` },
      { id: 't-waf', text: 'No: the WAF blocked the request and returned its 403 block page', why: 'The status is 200, not the 403 block page.' },
      { id: 't-200', text: 'Yes: a 200 response always proves the requested file was returned', why: 'Status alone is not proof: this application returns its error page with 200.' },
    ], correct: fa.travOk ? 't-yes' : 't-no',
    reason: fa.travOk ? `The request returned 200 with ${tr.size} bytes, which matches neither a PDF nor the error page in Exhibit B, so the server returned a different, small file.` : `The request returned 200, but the ${fa.errSize}-byte size is the custom error page from Exhibit B, so the traversal failed.`,
    takeaway: 'Do not judge success by status code alone; compare the size with known responses.',
    hints: ['Look up the custom error page size in Exhibit B.', 'Is the response size a PDF, the error page, or something else?'],
    evidence: [ev('A', [reqs.indexOf(tr) + 1]), ev('B', [6])], plausible: ['t-200'] }, o));

  // 4. SQLi remediation
  tasks.push(single({ ...tag, id: 'fix', exhibitRefs: ['A'], concept: 'compensating-control', prompt: 'Which action fixes the root cause of the vulnerability exploited on /products.php?',
    options: [
      { id: 'x-param', text: 'Use parameterized queries for the id parameter', why: 'Correct: prepared statements keep user input as data, so it cannot change the SQL structure.' },
      { id: 'x-waf', text: 'Add a WAF signature that blocks the word UNION', why: 'A WAF rule is a compensating control that attackers can often bypass with encoding or other keywords; the flaw stays in the code.' },
      { id: 'x-enc', text: 'HTML-encode all output from the products page', why: 'Output encoding fixes cross-site scripting, not SQL injection.' },
      { id: 'x-err', text: 'Hide database error messages from users', why: 'Suppressing errors only removes a clue; blind injection still works.' },
    ], correct: 'x-param',
    reason: 'SQL injection exists because input is concatenated into the query. Parameterized queries (prepared statements) remove that root cause; WAF rules and hidden errors only make exploitation harder.',
    takeaway: 'Remediate SQLi in code with parameterized queries; WAF rules are compensating.',
    hints: ['Remediation removes the flaw; a compensating control reduces risk.', 'Which option changes how the query is built?'],
    evidence: [ev('A', ln((q) => q.kind.startsWith('sqli')))], plausible: ['x-waf'] }, o));

  // 5. malicious sources (FP: approved scanner)
  // Every option is a source that appears in the log (a customer address that never appears could be dismissed unread).
  const seen = new Set(reqs.map((q) => q.ip));
  const custs = fa.users.filter((ip) => seen.has(ip));
  const srcs = [fa.attacker, fa.attacker2, ...(fa.nScanner ? [fa.scanner] : []), ...custs].slice(0, 5);
  tasks.push(multi({ ...tag, id: 'sources', exhibitRefs: ['A', 'B'], concept: 'false-positive-triage', domain: 'Security Operations', prompt: 'Which source addresses should be treated as hostile? Select 2.',
    options: srcs.map((ip) => ({ id: `s-${ip}`, text: ip, why: ip === fa.attacker ? `Correct: ${ip} ran SQL injection with an automated tool and extracted data.` : ip === fa.attacker2 ? `Correct: ${ip} sent XSS and traversal payloads.` : ip === fa.scanner ? `${ip} is the approved internal vulnerability scanner listed in Exhibit B: expected, not hostile.` : ip === fa.users[0] ? `${ip} searched for a product name with an apostrophe; nothing hostile.` : `${ip} only requested normal pages with normal responses.` })),
    correct: [`s-${fa.attacker}`, `s-${fa.attacker2}`],
    reason: `${fa.attacker} and ${fa.attacker2} sent attack payloads. ${fa.nScanner ? 'Scanner probes from an approved, documented source and a customer’s apostrophe are false positives.' : 'A customer’s apostrophe search is a false positive.'}`,
    takeaway: 'Check known-good sources (approved scanners) before escalating.',
    hints: ['Which addresses sent decoded payloads?', 'Is any source documented in Exhibit B?'],
    evidence: [ev('A', ln((q) => q.ip === fa.attacker || q.ip === fa.attacker2))], plausible: fa.nScanner ? [`s-${fa.scanner}`] : [`s-${fa.users[0]}`] }, o));

  // 6. XSS remediation
  tasks.push(single({ ...tag, id: 'xss', exhibitRefs: ['A'], concept: 'xss', prompt: `The payload on line ${reqs.indexOf(R('xss')) + 1} was reflected in the search page. What is the most effective fix?`,
    options: [
      { id: 'y-enc', text: 'Context-aware output encoding of the q parameter', why: 'Correct: encoding on output makes the browser render the payload as text instead of markup.' },
      { id: 'y-csp', text: 'Add a Content-Security-Policy header and change nothing else', why: 'CSP is valuable defense in depth but a compensating control; the reflection flaw remains.' },
      { id: 'y-len', text: 'Limit the search box to 40 characters', why: 'Short payloads still fit; length limits do not remove the injection point.' },
      { id: 'y-sql', text: 'Use parameterized queries for the search', why: 'Parameterized queries stop SQL injection, not script injection into HTML.' },
    ], correct: 'y-enc',
    reason: 'Reflected XSS happens because user input is written into HTML without encoding. Context-aware output encoding fixes it; CSP and input limits only reduce impact.',
    takeaway: 'XSS: encode output for its context; CSP is defense in depth.',
    hints: ['Where does the payload end up: in SQL or in HTML?', 'Which option changes how the page writes the input back out?'],
    evidence: [ev('A', ln((q) => q.kind === 'xss'))], plausible: ['y-csp'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'web-attacks', title: ph.pick([`Attacks against ${fa.site}`, 'WAF alerts on the storefront', 'Suspicious requests in the access log', 'Injection attempts on the web app']),
    intro: ph.pick(['The WAF raised several alerts overnight and the web team wants to know whether anything got through.', 'A customer reported odd behaviour on the search page.', 'Your SIEM correlated 500 errors with WAF blocks on the public site.', 'An external researcher emailed about a possible injection flaw.']),
    context: ph.pick([`${fa.org} stores customer accounts in the same database as the product catalog.`, `${fa.org} runs a weekly internal vulnerability scan against the site.`, `${fa.org}'s download page returns its custom error page with HTTP 200 when a file is missing.`]),
    variant: fa.travOk ? 'traversal-success' : 'traversal-failed', artifacts: [A, B], tasks,
    walkthrough: [
      { text: 'Decode the payloads and group requests by source address.', evidenceRefs: [ev('A', ln((q) => q.ip === fa.attacker || q.ip === fa.attacker2))] },
      { text: 'For each attack, compare status and size with Exhibit B: 403/199 bytes is the WAF; 500 is an error; a large 200 on the product page is data.', evidenceRefs: [ev('A', ln((q) => q.kind === 'sqli-ok')), ev('B', [3])] },
      { text: fa.travOk ? `The traversal returned ${tr.size} bytes: not a PDF and not the error page, so it likely leaked /etc/passwd.` : `The traversal returned the ${fa.errSize}-byte error page with 200: failed despite the status.`, evidenceRefs: [ev('A', [reqs.indexOf(tr) + 1])] },
      { text: `Ignore ${fa.nScanner ? 'the approved scanner and ' : ''}the apostrophe search: false positives.`, evidenceRefs: [ev('A', ln((q) => q.kind === 'fp-search' || q.kind === 'scanner'))] },
      { text: 'Candidates lose points by trusting status codes alone and by choosing WAF rules as the fix.' },
    ],
    meta: { falsePositives: fa.nScanner, mixedFormat: fa.offset !== 0 },
    fingerprint: [`web:${fa.travOk}`, fa.site, fa.attacker, fa.attacker2],
  };
}

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const [A, B] = seg.artifacts;
  const reqs = A.lines.map((l, i) => { const m = /^(\S+) - - \[([^\]]+)\] "GET (\S+) HTTP\/1\.1" (\d+) (\d+) "-" "(.*)"$/.exec(l)!; return { line: i + 1, ip: m[1], t: parseClf(m[2])!, path: dec(m[3]), status: Number(m[4]), size: Number(m[5]) }; });
  for (let i = 1; i < reqs.length; i++) if (reqs[i].t < reqs[i - 1].t) problems.push('log out of order after normalizing offsets');
  const brow = B.lines.slice(2).map(cells);
  const prod = /(\d+)-(\d+) bytes/.exec(brow[0][1])!.map(Number);
  const errSize = Number(/(\d+) bytes/.exec(brow[3][1])![1]);
  const approved = brow.filter((c) => /Approved/.test(c[1])).map((c) => c[0]);
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const sql = (p: string) => /union\s+select|'\s*or\s*'|'\s*$|--/i.test(p);
  const xss = (p: string) => /<script|onerror=|javascript:/i.test(p);
  const trav = (p: string) => /\.\.\//.test(p);
  const okSql = reqs.filter((q) => q.path.startsWith('/products.php') && sql(q.path) && q.status === 200 && q.size > prod[2] * 2);
  if (okSql.length !== 1) problems.push(`expected one successful SQLi, found ${okSql.length}`);
  const t1 = t('sqli'); if (t1) keys.sqli = { ids: t1.options.filter((o) => o.text.startsWith(`Line ${okSql[0]?.line} (`)).map((o) => o.id) };
  const cl = t('classify');
  if (cl) keys.classify = { rows: Object.fromEntries((cl.rows ?? []).map((row) => {
    const p = row.label.replace(/^Line \d+: /, ''); const q = p.split('=').slice(1).join('=');
    const label = xss(p) ? 'Cross-site scripting' : trav(p) ? 'Directory traversal' : /union|\bor\s*'1'\s*=\s*'1|'\s*$/i.test(q) ? 'SQL injection' : 'Benign';
    return [row.id, choiceByLabel(cl, label) ?? '?'];
  })) };
  const tt = t('trav');
  if (tt) {
    const lnum = Number(/line (\d+)/.exec(tt.prompt)![1]);
    const q = reqs[lnum - 1];
    const ok = q.status === 200 && q.size !== errSize && q.size < 180000;
    keys.trav = { ids: tt.options.filter((o) => (ok ? /^Yes: a 200 with a small/ : /^No: the response is exactly/).test(o.text)).map((o) => o.id) };
  }
  // Root-cause fixes by flaw class: parameterized queries for SQL injection, output encoding for reflected XSS.
  const fx = t('fix'); if (fx) keys.fix = { ids: fx.options.filter((o) => /^Use parameterized queries/.test(o.text)).map((o) => o.id) };
  const hostile = new Set(reqs.filter((q) => (sql(q.path.split('?q=')[0]) || xss(q.path) || trav(q.path) || /union/i.test(q.path)) && !approved.includes(q.ip)).map((q) => q.ip));
  const st = t('sources'); if (st) keys.sources = { ids: st.options.filter((o) => hostile.has(o.text)).map((o) => o.id) };
  const xt = t('xss'); if (xt) keys.xss = { ids: xt.options.filter((o) => /^Context-aware output encoding/.test(o.text)).map((o) => o.id) };
  return { keys, problems };
}

export const accessLog: PbqTemplate<Facts> = {
  id: 'web-attacks', version: 5, topic: 'webapp', domain: 'Vulnerability Management', name: 'Injection, XSS and traversal in access logs',
  concepts: ['web-status-size', 'sqli', 'traversal', 'xss', 'compensating-control', 'false-positive-triage'],
  variants: ['traversal-success', 'traversal-failed'], provides: ['attacker-ip'], accepts: [],
  drawFacts, build, solve,
};
