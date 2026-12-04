/**
 * Web app 1: an exam-sized Apache/nginx combined log with SQLi, XSS and traversal attempts; status code and response size
 * against the runbook's baselines decide success; remediation vs compensating control. The runbook (reference) lists the
 * normal sizes, the error and block pages, the approved scanner, an authorized penetration test with its window, the log
 * sources (at L3 web2 logged no response size for a while) and the database audit log. The anchor is a WAF SQL injection
 * alert on one source: a UNION query that returned data, from an attacker or from the test vendor outside its window
 * (plain); the vendor inside its window with nothing returned (benign); or a UNION query whose reply size web2 did not
 * record (L3 gap: check the database audit log).
 */
import { cells } from '../../engines/log';
import { combinedLine } from '../../engines/log';
import { DOC_NETS, PRIVATE_NETS } from '../../engines/pools';
import { drawBaseTime, dt, MIN, parseClf, SEC } from '../../engines/time';
import type { Streams } from '../../rng';
import { choiceByLabel } from '../../solverView';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { table } from '../../text';
import { ev, multi, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

const enc = (s: string) => s.replace(/%/g, '%25').replace(/ /g, '%20').replace(/'/g, '%27').replace(/"/g, '%22').replace(/</g, '%3C').replace(/>/g, '%3E').replace(/\(/g, '%28').replace(/\)/g, '%29');
const dec = (s: string) => { try { return decodeURIComponent(s); } catch { return s; } };
type Variant = 'plain' | 'benign' | 'gap';
type Mode = 'external' | 'scope' | 'benign' | 'gap';
type Tag = 'normal' | 'pdf' | 'chain-err' | 'chain-waf' | 'chain-ok' | 'xss-waf' | 'xss' | 'trav' | 'fp-search' | 'scanner' | 'sleep' | 'probe' | 'vendor' | 'blocked';
interface Req { t: number; seq: number; ip: string; path: string; status: number; size: number; tag: Tag; ua: string; srv: 1 | 2; rule?: string }
interface Facts {
  kind: Variant; mode: Mode; attacker: string; attacker2: string; sleeper: string; prober: string; blocker: string; vendor: string; scanner: string; users: string[];
  base: number; travOk: boolean; errSize: number; prodSize: [number, number]; nScanner: number; offset: number; site: string; org: string; level: Level;
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const drawn: Variant = level === 1 ? 'plain' : level === 2 ? (f.chance(0.1) ? 'benign' : 'plain') : f.weighted<Variant>([['benign', 0.17], ['gap', 0.3], ['plain', 0.53]]);
  const kind: Variant = core ? 'plain' : drawn;
  // From L2 a plain alert is sometimes the test vendor outside its agreed window (BN-5: out of scope is not authorized).
  const mode: Mode = kind === 'benign' ? 'benign' : kind === 'gap' ? 'gap' : level > 1 && !core && f.chance(0.3) ? 'scope' : 'external';
  const [n1, n2, n3] = f.shuffle(DOC_NETS);
  const net = core ? core.internalNet.replace(/\.0\/24$/, '') : f.pick(PRIVATE_NETS);
  const used = new Set<string>();
  const ip = (pfx: string, lo = 2, hi = 254) => { let a: string; do a = `${pfx}.${f.int(lo, hi)}`; while (used.has(a)); used.add(a); return a; };
  const attacker = core?.actorIp ?? ip(n1); used.add(attacker);
  const attacker2 = core?.actorIp2 ?? ip(n2); used.add(attacker2);
  const lo = f.int(46, 52) * 100;
  const k = level === 1 ? 1 : level === 2 ? 2 : 3;
  return {
    kind, mode, attacker, attacker2, sleeper: ip(n1), prober: ip(n2), blocker: ip(n1), vendor: ip(n3, 200, 254), scanner: `${net}.${f.int(200, 250)}`,
    users: Array.from({ length: 7 }, () => ip(n3, 2, 199)), base: core?.baseTime ?? drawBaseTime(f), travOk: f.chance(0.5),
    errSize: f.int(1180, 1320), prodSize: [lo, lo + f.int(3, 6) * 100], nScanner: k, offset: level === 3 ? f.pick([120, 60, -300]) : 0,
    site: core ? `shop.${core.domain}` : f.pick(['shop.example.com', 'portal.example.org', 'store.example.net']), org: core?.org ?? f.pick(['Meridian Retail Group', 'Arcadia Software', 'Calder Freight']), level,
  };
}

const UA_B = ['Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)', 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X)'];
const UA_TOOL = 'python-requests/2.31';
const VERDICT = {
  escalate: 'Escalate: the reply carried rows to that source',
  close: 'Close: an authorized test inside its agreed window',
  unknown: 'Cannot tell yet: no size was logged for that reply',
  waf: 'Close: the WAF blocked it, so nothing reached the site',
  status: 'Close: the server only answered errors, not real data',
  every: 'Escalate: every WAF alert on the site means a breach',
} as const;
type VKey = keyof typeof VERDICT;
const hm = (t: number) => dt(t).slice(11, 16);

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const mode = fa.mode; const benign = mode === 'benign'; const gapK = mode === 'gap';
  const nOpts = level === 1 ? 4 : level === 2 ? 5 : 6;
  const reqs: Req[] = [];
  let seq = 0;
  const uaOf = new Map<string, string>();
  const browser = (ip: string) => { if (!uaOf.has(ip)) uaOf.set(ip, n.pick(UA_B)); return uaOf.get(ip)!; };
  const add = (t: number, ip: string, path: string, status: number, size: number, tag: Tag, ua = browser(ip), srv: 1 | 2 = 1, rule?: string) => { const q: Req = { t, seq: seq++, ip, path, status, size, tag, ua, srv, rule }; reqs.push(q); return q; };
  const pSize = () => n.int(fa.prodSize[0], fa.prodSize[1]);
  const T0 = fa.base;
  // The test vendor's agreed window, and (L3) the stretch in which web2 logged no response sizes.
  const win = { from: T0 - 50 * MIN, to: T0 + 10 * MIN };
  const mis = level === 3 ? { from: T0 + 35 * MIN, to: T0 + 55 * MIN } : null;
  const inMis = (t: number) => !!mis && t >= mis.from - MIN && t <= mis.to + MIN;
  const any = () => { let t: number; do t = T0 + n.int(-90, 80) * MIN + n.int(0, 59) * SEC; while (inMis(t)); return t; };
  const chainIp = mode === 'scope' ? fa.vendor : fa.attacker;
  const F = mode === 'external' ? fa.attacker : mode === 'gap' ? fa.prober : fa.vendor;
  const uaFor = (ip: string, tool: string) => (ip === F || ip === fa.vendor ? UA_TOOL : tool);

  // The SQL injection chain: an error, a WAF block, then a UNION query whose reply is several product pages long.
  let tc = mode === 'scope' ? win.to + n.int(25, 60) * MIN : n.int(0, 1) ? T0 + n.int(-80, -60) * MIN : T0 + n.int(12, 25) * MIN;
  const chainErr = add(tc, chainIp, `/products.php?id=${enc("7'")}`, 500, n.int(560, 640), 'chain-err', uaFor(chainIp, 'sqlmap/1.7.2'), 1, 'SQLi: quote');
  add(tc += n.int(3, 8) * SEC, chainIp, `/products.php?id=${enc("7' OR '1'='1")}`, 403, 199, 'chain-waf', uaFor(chainIp, 'sqlmap/1.7.2'), 1, 'SQLi: boolean');
  const chainOk = add(tc += n.int(3, 8) * SEC, chainIp, `/products.php?id=${enc('7 UNION SELECT username,password FROM users--')}`, 200, fa.prodSize[1] * 3 + n.int(100, 900), 'chain-ok', uaFor(chainIp, 'sqlmap/1.7.2'), 1, 'SQLi: UNION');
  // Another source tried once and was blocked.
  const blockQ = add(any(), fa.blocker, `/products.php?id=${enc("3' OR '1'='1")}`, 403, 199, 'blocked', 'sqlmap/1.7.2', 1, 'SQLi: boolean');
  // XSS and traversal from a second source.
  let t2 = T0 + n.int(-30, -15) * MIN;
  add(t2, fa.attacker2, `/search?q=${enc('<script>alert(1)</script>')}`, 403, 199, 'xss-waf', undefined, 1, 'XSS: script tag');
  const xssQ = add(t2 += n.int(5, 20) * SEC, fa.attacker2, `/search?q=${enc('"><img src=x onerror=alert(1)>')}`, 200, n.int(3050, 3250), 'xss');
  const travQ = add(t2 += n.int(5, 20) * SEC, fa.attacker2, `/download.php?file=${enc('../../../../etc/passwd')}`, 200, fa.travOk ? n.int(1650, 2200) : fa.errSize, 'trav', undefined, 1, 'Path traversal');
  // A time-based blind probe: an ordinary-sized 200, so nothing visibly came back.
  const sleepQ = add(any(), fa.sleeper, `/products.php?id=${enc('9 AND SLEEP(5)')}`, 200, pSize(), 'sleep', 'sqlmap/1.7.2', 1, 'SQLi: time-based');
  // The prober's UNION query: a column-count error, or (L3 gap) answered by web2 while it logged no sizes.
  const probeT = gapK ? mis!.from + n.int(3, 15) * MIN + n.int(0, 59) * SEC : any();
  const probeQ = add(probeT, fa.prober, `/products.php?id=${enc('4 UNION SELECT card_no,expiry FROM payments--')}`, gapK ? 200 : 500, gapK ? 0 : n.int(560, 640), 'probe', UA_TOOL, gapK ? 2 : 1, 'SQLi: UNION');
  // The test vendor: inside its window (benign probes), or (scope) the chain above, after the window closed.
  if (mode !== 'scope') {
    let tv = win.from + n.int(5, 40) * MIN;
    add(tv, fa.vendor, `/products.php?id=${enc("12' OR '1'='1")}`, 403, 199, 'vendor', UA_TOOL, 1, 'SQLi: boolean');
    add(tv += n.int(4, 12) * SEC, fa.vendor, `/products.php?id=${enc("12'")}`, 500, n.int(560, 640), 'vendor', UA_TOOL, 1, 'SQLi: quote');
    if (level > 1) add(tv += n.int(4, 12) * SEC, fa.vendor, `/products.php?id=${enc('12 AND 1=2')}`, 200, pSize(), 'vendor', UA_TOOL, 1, 'SQLi: tautology');
  }
  // Near misses: a customer's search with an apostrophe, and a large but normal PDF download.
  const fpQ = add(any(), fa.users[0], `/search?q=${enc("o'brien hiking boots")}`, 200, n.int(3000, 3300), 'fp-search', undefined, 1, 'SQLi: quote');
  const pdfQ = add(any(), fa.users[1], `/download.php?file=catalog-2025.pdf`, 200, n.int(400_000, 450_000), 'pdf');
  for (let i = 0; i < fa.nScanner; i++) add(any(), fa.scanner, ['/.git/config', '/phpinfo.php', '/backup.zip'][i], 404, fa.errSize, 'scanner', 'internal-vuln-scanner/4.2', 1, 'Recon: sensitive file');
  const target = level === 1 ? n.int(18, 23) : level === 2 ? n.int(42, 47) : n.int(66, 72);
  let i = 0;
  while (reqs.length < target) {
    // The first noise lines come from every customer, so each customer address a task offers is in the log.
    const u = i < fa.users.length ? fa.users[i] : n.pick(fa.users);
    i++;
    const page = n.pick(['/products.php?id=', '/products.php?id=', '/', '/search?q=', '/download.php?file=']);
    const t = mis && n.chance(0.25) ? mis.from + n.int(0, 19) * MIN + n.int(0, 59) * SEC : any();
    const srv: 1 | 2 = level === 3 && n.chance(0.5) ? 2 : 1;
    if (page === '/products.php?id=') add(t, u, `${page}${n.int(2, 60)}`, 200, pSize(), 'normal', undefined, srv);
    else if (page === '/search?q=') add(t, u, `${page}${n.pick(['tent', 'rain+jacket', 'stove', 'boots'])}`, 200, n.int(3000, 3300), 'normal', undefined, srv);
    else if (page === '/download.php?file=') add(t, u, `${page}${n.pick(['manual-x2.pdf', 'warranty.pdf'])}`, 200, n.int(180_000, 360_000), 'normal', undefined, srv);
    else add(t, u, '/', 200, n.int(8200, 8600), 'normal', undefined, srv);
  }
  // At L3 every second line outside the important ones comes from web2, which logs local time with its offset.
  if (level === 3) reqs.forEach((q) => { if (q.tag !== 'normal' && q.tag !== 'probe') q.srv = q.seq % 2 && !inMis(q.t) ? 2 : 1; });
  reqs.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const noSize = (q: Req) => q.srv === 2 && !!mis && q.t >= mis.from && q.t <= mis.to;
  const lines = reqs.map((q) => combinedLine(q.ip, q.t, 'GET', q.path, q.status, noSize(q) ? '-' : q.size, q.ua, q.srv === 2 ? fa.offset : 0));
  const A = { id: 'A', kind: 'log' as const, title: `Access log for ${fa.site}${level === 3 ? ' (web1 and web2 merged; each line shows its own UTC offset)' : ''}`, source: 'Apache/nginx combined log format', lines };
  const L = (q: Req) => reqs.indexOf(q) + 1;
  // Exhibit B: the WAF's alerts (UTC). The img-tag XSS matched no rule.
  const alerts = reqs.filter((q) => q.rule);
  const B = { id: 'B', kind: 'table' as const, title: `WAF alerts, ${dt(T0).slice(0, 10)} (UTC)`, source: 'Web application firewall', ordered: true,
    lines: table(['time', 'client', 'rule', 'action'], alerts.map((q) => [dt(q.t).slice(11), q.ip, q.rule!, q.status === 403 ? 'Blocked' : 'Logged'])) };
  const bL = (pred: (q: Req) => boolean) => alerts.flatMap((q, j) => (pred(q) ? [j + 3] : []));
  const ln = (pred: (q: Req) => boolean) => reqs.flatMap((q, j) => (pred(q) ? [j + 1] : []));

  // Reference: the web team's runbook.
  const offTxt = `UTC${fa.offset < 0 ? '-' : '+'}${String(Math.abs(fa.offset) / 60).padStart(2, '0')}00`;
  const regRows: string[][] = [
    ['/products.php?id=<n>', `200, ${fa.prodSize[0]}-${fa.prodSize[1]} bytes`],
    ['/search?q=<text>', '200, 3000-3300 bytes'],
    ['/download.php?file=<name>', '200, PDFs of 180000-450000 bytes'],
    ['Custom error page (missing file)', `${fa.errSize} bytes: 404 for pages, but 200 from /download.php`],
    ['WAF block page', '403, 199 bytes'],
    ['WAF rules', 'Boolean and script-tag rules block; the other SQLi rules only log (tuning review)'],
    [fa.scanner, 'Approved internal vulnerability scanner (weekly)'],
    [fa.vendor, `Authorized penetration test, ${hm(win.from)}-${hm(win.to)} UTC today only`],
    ['Access log', level === 3 ? `web1 logs UTC; web2 logs local time (${offTxt}) and, from ${hm(mis!.from)} to ${hm(mis!.to)} UTC, logged "-" as the size (module misconfigured)` : 'Single server, UTC; complete for the day'],
    ['Database audit log', 'Records every query and the rows it returned, with the web request that sent it'],
    ['Static assets', 'Served by the CDN; not in this log'],
  ];
  const R = referenceExhibit({ id: 'C', title: 'Web team runbook: normal responses, known sources and log sources', source: 'Web team runbook', columns: ['Page or source', 'Normal response or note'], rows: regRows });
  const RI = R.id;
  const rL = (item: string) => { const j = regRows.findIndex((x) => x[0] === item); return j < 0 ? [] : [j + 3]; };
  const tag = { topic: 'webapp' as const };
  const tasks: Task[] = [];
  // Near misses named in a task's plausible list are always among its options.
  const pickOpts = (key: Opt, others: Opt[], must: string[] = []) => o.shuffle([key, ...others.filter((x) => must.includes(x.id)), ...o.shuffle(others.filter((x) => !must.includes(x.id)))].slice(0, nOpts));
  const fLines = reqs.filter((q) => q.ip === F);
  const fAlert = alerts.find((q) => q.ip === F)!;
  const lineText = (q: Req) => `Line ${L(q)}`;

  // 1. the WAF alert (anchor)
  const vKey: VKey = benign ? 'close' : gapK ? 'unknown' : 'escalate';
  const vWhy: Record<VKey, string> = {
    escalate: vKey === 'escalate' ? `Correct (IR-4): ${F}’s UNION query on line ${L(chainOk)} returned ${chainOk.size} bytes, about three product pages, so rows came back.${mode === 'scope' ? ` ${F} is the test vendor, but this was after its window closed (BN-5).` : ''}` : benign ? `None of ${F}’s replies is larger than a normal page, and its test was authorized.` : `The reply size for ${F}’s UNION query was not logged, so it cannot show that data came back.`,
    close: vKey === 'close' ? `Correct (BN-1, BN-3): ${F} is the authorized test vendor in Exhibit ${RI}, every request is inside its window, and nothing returned data.` : mode === 'scope' ? `${F} is the test vendor, but its window closed at ${hm(win.to)} UTC; these requests came later, so they are not authorized (BN-5).` : `${F} is not the authorized vendor in Exhibit ${RI}.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): web2 logged "-" for the size of the reply on line ${L(probeQ)} (Exhibit ${RI}), so the log cannot say whether rows came back.` : `Every reply of ${F} has a logged size, so the log does decide it.`,
    waf: `The WAF blocked only some requests (403); ${gapK || mode === 'external' || mode === 'scope' ? 'the UNION query got a 200' : 'others got through to the application'}.`,
    status: 'Status alone does not decide it; compare the reply sizes with Exhibit ' + RI + '.',
    every: 'An alert is not a breach; the replies show whether data came back.',
  };
  const vPl = benign ? ['v-escalate', 'v-every'] : gapK ? ['v-escalate', 'v-status'] : mode === 'scope' ? ['v-close', 'v-waf'] : ['v-waf', 'v-status'];
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', 'B', RI], concept: 'web-status-size', rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'AN-2'] : mode === 'scope' ? ['IR-4', 'BN-5'] : ['IR-4'],
    prompt: `The WAF raised an SQL injection alert for ${F} at ${dt(fAlert.t).slice(11)} UTC (Exhibit B). How should it be handled?`,
    options: pickOpts({ id: `v-${vKey}`, text: VERDICT[vKey], why: vWhy[vKey] }, (Object.keys(VERDICT) as VKey[]).filter((k) => k !== vKey).map((k) => ({ id: `v-${k}`, text: VERDICT[k], why: vWhy[k] })), vPl), correct: `v-${vKey}`,
    reason: benign ? `${F} is the authorized test vendor (Exhibit ${RI}), all of its requests fall inside ${hm(win.from)}-${hm(win.to)} UTC, and none of its replies is larger than a normal page. Close the alert and note the test.`
      : gapK ? `${F}’s UNION query on line ${L(probeQ)} got a 200, but web2 logged "-" instead of the size during its misconfiguration (Exhibit ${RI}), so whether rows came back is unknown.`
        : `${F}’s UNION query on line ${L(chainOk)} returned ${chainOk.size} bytes against a normal ${fa.prodSize[0]}-${fa.prodSize[1]} (Exhibit ${RI}): rows came back.${mode === 'scope' ? ` ${F} is the test vendor, but the window closed at ${hm(win.to)} UTC, so this is not authorized.` : ''}`,
    takeaway: 'Check who sent it, whether it was authorized at that time, and what came back.',
    hints: [`Find ${F}’s lines in Exhibit A.`, `Compare the source, times and sizes with Exhibit ${RI}.`],
    evidence: [ev('B', [bL((q) => q === fAlert)[0]]), ev('A', ln((q) => q.ip === F && (benign || q.tag === 'chain-ok' || q.tag === 'probe'))), ev(RI, benign || mode === 'scope' ? rL(fa.vendor) : gapK ? rL('Access log') : rL('/products.php?id=<n>'))],
    plausible: vPl }, o));

  // 2. the missing size (L3 gap)
  if (gapK) {
    const G: Opt[] = [
      { id: 'g-db', text: 'Check the database audit log for that request’s query', why: `Correct (AN-2): Exhibit ${RI} says the database audit log records every query and the rows it returned, with the web request that sent it.` },
      { id: 'g-close', text: 'Close it: the page answered without any error at all', why: 'Violates AN-1: a success status says the page answered, not what was in it, and the size is missing.' },
      { id: 'g-esc', text: 'Declare a confirmed breach of the payments table right now', why: 'Nothing shows rows came back yet; one independent check settles it first.' },
      { id: 'g-replay', text: 'Replay the same query against production to see the reply', why: 'That runs the attack again on the live site.' },
      { id: 'g-waf', text: 'Ask the WAF team whether the UNION rule fired correctly', why: 'The rule fired correctly; the question is what came back.' },
      { id: 'g-size', text: 'Assume a normal page size, since the page answered fine', why: 'Violates AN-1: an assumption is not evidence.' },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `How should the team settle the alert on ${F}?`, options: o.shuffle(G), correct: 'g-db',
      reason: `web2 logged "-" for the size while its logging module was misconfigured, so the access log cannot show what the query returned. The database audit log (Exhibit ${RI}) records the query and the rows it returned.`,
      takeaway: 'When one source goes blind, settle it with an independent one.',
      hints: [`Why is there no size on line ${L(probeQ)}?`, `Which other source in Exhibit ${RI} records queries?`],
      evidence: [ev('A', [L(probeQ)]), ev(RI, [...rL('Access log'), ...rL('Database audit log')])], plausible: ['g-close', 'g-esc'] }, o));
  }

  // 3. which request returned database data
  const Q: Opt[] = [
    { id: 'q-ok', text: lineText(chainOk), why: `Correct: a 200 of ${chainOk.size} bytes, about three times the normal product page in Exhibit ${RI}: the UNION query added rows.` },
    { id: 'q-err', text: lineText(chainErr), why: 'The single quote caused a 500 error: the parameter is injectable, but no data came back.' },
    { id: 'q-fp', text: lineText(fpQ), why: 'A customer search with an apostrophe; status and size are normal for the search page.' },
    { id: 'q-sleep', text: lineText(sleepQ), why: `A time-based blind probe: its reply is an ordinary product page size, so nothing visible came back.` },
    { id: 'q-pdf', text: lineText(pdfQ), why: `Large, but a normal PDF download size for /download.php in Exhibit ${RI}.` },
    { id: 'q-trav', text: lineText(travQ), why: 'A traversal attempt on the download page, not a database query.' },
  ];
  tasks.push(single({ ...tag, id: 'sqli', exhibitRefs: ['A', RI], concept: 'web-status-size', prompt: 'Which request most likely returned rows from the database to the sender?',
    options: pickOpts(Q[0], Q.slice(1), ['q-err', 'q-sleep', 'q-fp']), correct: 'q-ok',
    reason: `Only the UNION SELECT request on line ${L(chainOk)} returned a 200 far larger than the normal product page range (${fa.prodSize[0]}-${fa.prodSize[1]} bytes, Exhibit ${RI}). The extra bytes are the injected query results.`,
    takeaway: 'Success = expected status AND an abnormal size compared with the page baseline.',
    hints: [`Compare each reply size with the normal ranges in Exhibit ${RI}.`, 'A 500, a 403 or an ordinary size tells you something different from a large 200.'],
    evidence: [ev('A', [L(chainOk)]), ev(RI, rL('/products.php?id=<n>'))], plausible: ['q-err', 'q-sleep', 'q-fp'] }, o));

  // 4. classify requests (four categories, five rows)
  const choices = [{ id: 'k-sqli', text: 'SQL injection' }, { id: 'k-xss', text: 'Cross-site scripting' }, { id: 'k-trav', text: 'Directory traversal' }, { id: 'k-ok', text: 'Benign' }];
  const cRows = o.shuffle([chainOk, xssQ, travQ, fpQ, sleepQ, ...(level === 2 ? [chainErr] : [])]);
  const kc = (q: Req) => (q === xssQ ? 'k-xss' : q === travQ ? 'k-trav' : q === fpQ ? 'k-ok' : 'k-sqli');
  const cWhy = (q: Req) => (q === chainOk ? 'UNION SELECT appends a second query to the page’s own: SQL injection.' : q === chainErr ? 'A lone quote after a number is a classic SQL injection test.' : q === sleepQ ? 'AND SLEEP(5) asks the database to pause: a time-based blind SQL injection.' : q === xssQ ? 'An injected img tag with an onerror handler is a cross-site scripting payload.' : q === travQ ? 'Repeated ../ sequences try to escape the web root: directory traversal.' : 'An apostrophe inside a normal product search is ordinary input, a false positive for naive SQLi rules.');
  tasks.push(rowsTask('dropdown', { ...tag, id: 'classify', exhibitRefs: ['A'], concept: 'sqli', prompt: 'Classify each request from Exhibit A (payloads shown decoded).', choices,
    rows: cRows.map((q, j) => ({ id: `c-${j}`, label: `Line ${L(q)}: ${dec(q.path)}`, correct: kc(q), why: cWhy(q) })),
    reason: 'Recognize the payload family from its syntax: quotes and SQL keywords, HTML or script injection, and ../ path sequences. A lone apostrophe in a natural-language search is not an attack.',
    takeaway: 'Decode the URL first, then classify by payload syntax, not by keywords alone.',
    hints: ['Decode %27 (quote), %20 (space), %3C and %3E (angle brackets).', 'Which line contains an apostrophe but no SQL syntax?'],
    evidence: [ev('A', cRows.map(L))], plausible: ['k-sqli'] }, o));

  // 5. did the traversal succeed?
  const TV: Opt[] = [
    { id: 't-yes', text: 'Yes: a 200 with a small size unlike any normal PDF', why: fa.travOk ? `Correct: ${travQ.size} bytes is neither a PDF nor the ${fa.errSize}-byte error page, consistent with /etc/passwd.` : `The ${travQ.size}-byte reply is exactly the custom error page size in Exhibit ${RI}.` },
    { id: 't-no', text: 'No: the size is exactly the custom error page', why: fa.travOk ? `The error page is ${fa.errSize} bytes; this reply is ${travQ.size} bytes.` : `Correct: the 200 status hides the custom error page (${fa.errSize} bytes), so no file was returned.` },
    { id: 't-waf', text: 'No: the WAF blocked it with its 403 block page', why: 'The status is 200, not the 403 block page.' },
    { id: 't-200', text: 'Yes: a 200 reply always proves the file came back', why: 'Status alone is not proof: this application returns its error page with 200.' },
    { id: 't-404', text: 'No: the server answered 404 for a missing file', why: 'The status is 200; this page hides missing files behind a 200.' },
    { id: 't-big', text: 'Yes: the reply is far bigger than the WAF block page', why: 'Every real page is bigger than the block page; compare with the error page instead.' },
  ];
  const tKey = fa.travOk ? 't-yes' : 't-no';
  tasks.push(single({ ...tag, id: 'trav', exhibitRefs: ['A', RI], concept: 'traversal', prompt: `Did the directory traversal on line ${L(travQ)} succeed?`,
    options: pickOpts(TV.find((x) => x.id === tKey)!, TV.filter((x) => x.id !== tKey), [fa.travOk ? 't-no' : 't-yes', 't-200']), correct: tKey,
    reason: fa.travOk ? `The request returned 200 with ${travQ.size} bytes, which matches neither a PDF nor the ${fa.errSize}-byte error page in Exhibit ${RI}, so the server returned a different, small file.` : `The request returned 200, but the ${fa.errSize}-byte size is the custom error page from Exhibit ${RI}, so the traversal failed.`,
    takeaway: 'Do not judge success by status code alone; compare the size with known replies.',
    hints: [`Look up the custom error page size in Exhibit ${RI}.`, 'Is the reply size a PDF, the error page, or something else?'],
    evidence: [ev('A', [L(travQ)]), ev(RI, rL('Custom error page (missing file)'))], plausible: [fa.travOk ? 't-no' : 't-yes', 't-200'] }, o));

  // 6. SQLi remediation
  const X: Opt[] = [
    { id: 'x-param', text: 'Use parameterized queries for the id parameter', why: 'Correct: prepared statements keep user input as data, so it cannot change the SQL structure.' },
    { id: 'x-waf', text: 'Add a WAF signature that blocks the word UNION', why: 'A WAF rule is a compensating control that attackers can often bypass with encoding or other keywords; the flaw stays in the code.' },
    { id: 'x-enc', text: 'HTML-encode all output from the products page', why: 'Output encoding fixes cross-site scripting, not SQL injection.' },
    { id: 'x-err', text: 'Hide database error messages from the users', why: 'Suppressing errors only removes a clue; blind injection still works.' },
    { id: 'x-strip', text: 'Strip single quotes from the id parameter', why: 'A numeric parameter needs no quote to inject (7 UNION SELECT ...); blacklists miss variants.' },
    { id: 'x-ro', text: 'Give the site’s database account read-only rights', why: 'Least privilege limits damage, but read-only access still lets the UNION query read the tables.' },
  ];
  tasks.push(single({ ...tag, id: 'fix', exhibitRefs: ['A'], concept: 'compensating-control', prompt: 'Which action fixes the root cause of the flaw exploited on /products.php?',
    options: pickOpts(X[0], X.slice(1), ['x-waf', 'x-strip', 'x-ro']), correct: 'x-param',
    reason: 'SQL injection exists because input is concatenated into the query. Parameterized queries (prepared statements) remove that root cause; WAF rules, filters and hidden errors only make exploitation harder.',
    takeaway: 'Remediate SQLi in code with parameterized queries; WAF rules are compensating.',
    hints: ['Remediation removes the flaw; a compensating control reduces risk.', 'Which option changes how the query is built?'],
    evidence: [ev('A', [L(chainOk)])], plausible: ['x-waf', 'x-strip', 'x-ro'] }, o));

  // 7. hostile sources (the flagged source is left out, so the shape never depends on the variant)
  // The flagged source and the source of the UNION extraction (an option of the sqli task) are left out.
  const inLog = new Set(reqs.map((q) => q.ip));
  const hostile = [fa.attacker, fa.attacker2, fa.sleeper, fa.prober, fa.blocker].filter((x) => x !== F && x !== chainIp && inLog.has(x));
  const nHost = level === 1 ? 2 : 3;
  const hostPick = o.shuffle(hostile).slice(0, nHost);
  const firstLine = (ip: string) => reqs.find((q) => q.ip === ip)!;
  const hWhy = (ip: string) => (ip === fa.attacker2 ? `Correct: ${ip} sent XSS and traversal payloads.` : ip === fa.sleeper ? `Correct: ${ip} sent a time-based blind SQL injection (SLEEP).` : ip === fa.prober ? `Correct: ${ip} sent a UNION query for the payments table.` : ip === fa.blocker ? `Correct: ${ip} sent a boolean SQL injection; the WAF blocked it, but it is still hostile.` : `Correct: ${ip} ran SQL injection with an automated tool.`);
  const benignSrc: Opt[] = [
    { id: `s-${fa.users[0]}`, text: fa.users[0], why: `${fa.users[0]} searched for a product name with an apostrophe; nothing hostile.` },
    { id: `s-${fa.scanner}`, text: fa.scanner, why: `${fa.scanner} is the approved internal vulnerability scanner in Exhibit ${RI}: expected, not hostile.` },
    ...(F !== fa.vendor ? [{ id: `s-${fa.vendor}`, text: fa.vendor, why: `${fa.vendor} is the authorized test vendor, and every request of it is inside its window (Exhibit ${RI}).` }] : []),
    { id: `s-${fa.users[1]}`, text: fa.users[1], why: `${fa.users[1]} downloaded a large but normal PDF.` },
  ];
  const sOpts = o.shuffle([...hostPick.map((ip) => ({ id: `s-${ip}`, text: ip, why: hWhy(ip) })), ...benignSrc.slice(0, nOpts - nHost)]);
  const vendorShown = sOpts.some((x) => x.text === fa.vendor);
  tasks.push(multi({ ...tag, id: 'sources', exhibitRefs: ['A', RI], concept: 'false-positive-triage', domain: 'Security Operations', prompt: `Apart from ${F}, which of these source addresses should be treated as hostile? Select ${nHost}.`,
    options: sOpts, correct: hostPick.map((ip) => `s-${ip}`),
    reason: `${hostPick.join(', ')} sent attack payloads. The approved scanner${vendorShown ? ' and the test vendor inside its window are' : ' is'} documented in Exhibit ${RI}, and the rest only made ordinary requests.`,
    takeaway: 'Check known-good sources (approved scanners, authorized tests) before escalating.',
    hints: ['Which addresses sent decoded payloads?', `Which sources does Exhibit ${RI} document, and when?`],
    evidence: [ev('A', hostPick.map((ip) => L(firstLine(ip)))), ev(RI, [...rL(fa.scanner), ...(vendorShown ? rL(fa.vendor) : [])])],
    plausible: [`s-${fa.scanner}`, ...(vendorShown ? [`s-${fa.vendor}`] : [])] }, o));

  // 8. XSS remediation
  const Y: Opt[] = [
    { id: 'y-enc', text: 'Context-aware output encoding of the q parameter', why: 'Correct: encoding on output makes the browser render the payload as text instead of markup.' },
    { id: 'y-csp', text: 'Add a Content-Security-Policy header and nothing else', why: 'CSP is valuable defense in depth but a compensating control; the reflection flaw remains.' },
    { id: 'y-len', text: 'Limit the search box to forty characters', why: 'Short payloads still fit; length limits do not remove the injection point.' },
    { id: 'y-sql', text: 'Use parameterized queries for the search', why: 'Parameterized queries stop SQL injection, not script injection into HTML.' },
    { id: 'y-http', text: 'Set the HttpOnly flag on the session cookie', why: 'HttpOnly stops scripts reading the cookie, but the injected script still runs.' },
    { id: 'y-waf', text: 'Block requests containing <script> at the WAF', why: 'The working payload used an img tag, not <script>; blacklists miss variants.' },
  ];
  tasks.push(single({ ...tag, id: 'xss', exhibitRefs: ['A'], concept: 'xss', prompt: `The payload on line ${L(xssQ)} was reflected in the search page. What is the most effective fix?`,
    options: pickOpts(Y[0], Y.slice(1), ['y-csp', 'y-waf']), correct: 'y-enc',
    reason: 'Reflected XSS happens because user input is written into HTML without encoding. Context-aware output encoding fixes it; CSP, cookie flags and filters only reduce impact.',
    takeaway: 'XSS: encode output for its context; CSP is defense in depth.',
    hints: ['Where does the payload end up: in SQL or in HTML?', 'Which option changes how the page writes the input back out?'],
    evidence: [ev('A', [L(xssQ)])], plausible: ['y-csp', 'y-waf'] }, o));

  // Anchors first; at L3 only tasks that need the runbook or a second exhibit are sampled after them.
  const order = level === 1 ? ['verdict', 'sqli', 'classify', 'trav', 'fix', 'sources', 'xss']
    : level === 2 ? ['verdict', 'sqli', 'sources', 'trav', 'classify', 'fix', 'xss']
      : gapK ? ['verdict', 'gap', 'sqli', 'sources', 'trav', 'classify'] : ['verdict', 'sqli', 'sources', 'trav', 'classify', 'fix'];
  const ordered = order.flatMap((id) => tasks.filter((x) => x.id === id));
  const ph = r.phrase;
  return {
    templateId: 'web-attacks', title: ph.pick([`Attacks against ${fa.site}`, 'WAF alerts on the storefront', 'Suspicious requests in the access log', 'Injection attempts on the web app']),
    intro: ph.pick([`The WAF raised several alerts overnight, one of them for ${F}, and the web team wants to know whether anything got through.`, `A customer reported odd behaviour on the search page, and the WAF flagged ${F}.`, `Your SIEM correlated 500 errors with WAF alerts on the public site, including one for ${F}.`]),
    context: ph.pick([`${fa.org} stores customer accounts in the same database as the product catalog.`, `${fa.org} runs a weekly internal vulnerability scan against the site.`, `${fa.org}'s download page returns its custom error page with HTTP 200 when a file is missing.`]),
    variant: fa.kind, artifacts: [A, B, R], tasks: ordered,
    walkthrough: [
      { text: `Check ${F}’s lines against Exhibit ${RI}: ${benign ? 'the authorized vendor inside its window, nothing returned, so close' : gapK ? 'a UNION query whose reply size web2 did not log, so check the database audit log' : mode === 'scope' ? 'the test vendor after its window closed, and a large reply, so escalate' : 'a UNION query with a large reply, so escalate'}.`, evidenceRefs: [ev('A', ln((q) => q.ip === F))] },
      { text: `Compare status and size with Exhibit ${RI}: 403/199 bytes is the WAF; 500 is an error; a large 200 on the product page is data.`, evidenceRefs: [ev('A', [L(chainOk)]), ev(RI, rL('/products.php?id=<n>'))] },
      { text: fa.travOk ? `The traversal returned ${travQ.size} bytes: not a PDF and not the error page, so it likely leaked /etc/passwd.` : `The traversal returned the ${fa.errSize}-byte error page with 200: failed despite the status.`, evidenceRefs: [ev('A', [L(travQ)])] },
      { text: 'Ignore the approved scanner, the vendor inside its window and the apostrophe search: false positives.', evidenceRefs: [ev('A', ln((q) => q.tag === 'fp-search' || q.tag === 'scanner'))] },
      { text: 'Candidates lose points by trusting status codes alone, by trusting the vendor outside its window, and by choosing WAF rules as the fix.' },
    ],
    meta: { falsePositives: fa.nScanner, mixedFormat: level === 3, outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined,
      verdict: benign ? `${F} is the authorized test vendor inside its window and nothing came back: the WAF alert is a false positive.` : undefined },
    fingerprint: ['web-attacks', mode, `web:${fa.travOk}`, fa.site, fa.attacker, fa.attacker2, F],
  };
}

const LINE = /^(\S+) - - \[([^\]]+)\] "GET (\S+) HTTP\/1\.1" (\d+) (\d+|-) "-" "(.*)"$/;

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const A = seg.artifacts.find((x) => x.id === 'A')!;
  const B = seg.artifacts.find((x) => x.id === 'C')!;
  const reqs = A.lines.map((l, i) => { const m = LINE.exec(l)!; return { line: i + 1, ip: m[1], t: parseClf(m[2])!, path: dec(m[3]), status: Number(m[4]), size: m[5] === '-' ? null : Number(m[5]) }; });
  for (let i = 1; i < reqs.length; i++) if (reqs[i].t < reqs[i - 1].t) problems.push('log out of order after normalizing offsets');
  const brow = B.lines.slice(2).map(cells).filter((c) => c.length >= 2 && c[0] !== '');
  const row = (pred: (c: string[]) => boolean) => brow.find(pred);
  const prodRow = row((c) => c[0].startsWith('/products.php'));
  const prod = prodRow ? /(\d+)-(\d+) bytes/.exec(prodRow[1])?.map(Number) : undefined;
  const errRow = row((c) => /^Custom error page/.test(c[0]));
  const errSize = errRow ? Number(/(\d+) bytes/.exec(errRow[1])?.[1]) : NaN;
  const approved = brow.filter((c) => /^Approved/.test(c[1])).map((c) => c[0]);
  const vRow = row((c) => /^Authorized penetration test/.test(c[1]));
  const day = new Date(reqs[0]?.t ?? 0).toISOString().slice(0, 10);
  const vWin = vRow ? /(\d\d:\d\d)-(\d\d:\d\d) UTC/.exec(vRow[1]) : null;
  const inWin = (t: number) => !!vWin && t >= Date.parse(`${day}T${vWin[1]}:00Z`) && t <= Date.parse(`${day}T${vWin[2]}:59Z`);
  const authorized = (ip: string) => !!vRow && vRow[0] === ip && reqs.filter((q) => q.ip === ip).every((q) => inWin(q.t));
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const sql = (p: string) => /union\s+select|'\s*or\s*'|'\s*$|--|sleep\(|\band\s+1=2/i.test(p);
  const xss = (p: string) => /<script|onerror=|javascript:/i.test(p);
  const trav = (p: string) => /\.\.\//.test(p);
  const recon = (p: string) => /^\/(\.git\/|phpinfo\.php|backup\.zip)/.test(p);
  if (!prod) problems.push('no product page size in the runbook');
  const big = (q: (typeof reqs)[number]) => !!prod && q.size !== null && q.size > prod[2] * 2;
  const okSql = reqs.filter((q) => q.path.startsWith('/products.php') && sql(q.path) && q.status === 200 && big(q));
  if (prod && okSql.length !== 1) problems.push(`expected one successful SQLi, found ${okSql.length}`);
  const opt = (tk: ReturnType<typeof t>, pred: (text: string) => boolean) => tk!.options.filter((x) => pred(x.text)).map((x) => x.id);

  const vt = t('verdict');
  if (vt) {
    const F = /alert for (\S+) at /.exec(vt.prompt)![1];
    const fl = reqs.filter((q) => q.ip === F);
    const fSql = fl.filter((q) => q.path.startsWith('/products.php') && sql(q.path) && q.status === 200);
    const blind = !!row((c) => c[0] === 'Access log' && /"-"/.test(c[1]));
    const v = authorized(F) && !fSql.some(big) ? VERDICT.close : fSql.some((q) => q.size === null) && blind ? VERDICT.unknown : fSql.some(big) ? VERDICT.escalate : null;
    if (!v) problems.push('verdict: no rule decides it'); else keys.verdict = { ids: opt(vt, (x) => x === v) };
  }
  const gt = t('gap');
  if (gt) { if (row((c) => c[0] === 'Database audit log')) keys.gap = { ids: opt(gt, (x) => /^Check the database audit log/.test(x)) }; else problems.push('gap: no database audit log in the runbook'); }
  const t1 = t('sqli'); if (t1) keys.sqli = { ids: opt(t1, (x) => x === `Line ${okSql[0]?.line}`) };
  const cl = t('classify');
  if (cl) keys.classify = { rows: Object.fromEntries((cl.rows ?? []).map((rw) => {
    const p = rw.label.replace(/^Line \d+: /, ''); const q = p.split('=').slice(1).join('=');
    const label = xss(p) ? 'Cross-site scripting' : trav(p) ? 'Directory traversal' : /union|\bor\s*'1'\s*=\s*'1|'\s*$|sleep\(/i.test(q) ? 'SQL injection' : 'Benign';
    return [rw.id, choiceByLabel(cl, label) ?? '?'];
  })) };
  const tt = t('trav');
  if (tt) {
    const q = reqs[Number(/line (\d+)/.exec(tt.prompt)![1]) - 1];
    if (Number.isNaN(errSize)) problems.push('trav: no error page size in the runbook');
    else { const ok = q.status === 200 && q.size !== errSize && (q.size ?? 0) < 180000; keys.trav = { ids: opt(tt, (x) => (ok ? /^Yes: a 200 with a small/ : /^No: the size is exactly/).test(x)) }; }
  }
  const fx = t('fix'); if (fx) keys.fix = { ids: opt(fx, (x) => /^Use parameterized queries/.test(x)) };
  const hostile = new Set(reqs.filter((q) => (sql(q.path.split('?q=')[0]) || xss(q.path) || trav(q.path) || recon(q.path)) && !approved.includes(q.ip) && !authorized(q.ip)).map((q) => q.ip));
  const st = t('sources'); if (st) keys.sources = { ids: opt(st, (x) => hostile.has(x)) };
  const xt = t('xss'); if (xt) keys.xss = { ids: opt(xt, (x) => /^Context-aware output encoding/.test(x)) };
  return { keys, problems };
}

export const accessLog: PbqTemplate<Facts> = {
  id: 'web-attacks', version: 6, topic: 'webapp', domain: 'Vulnerability Management', name: 'Injection, XSS and traversal in access logs',
  concepts: ['web-status-size', 'sqli', 'traversal', 'xss', 'compensating-control', 'false-positive-triage', 'collection-gap', 'time-normalization'],
  variants: ['plain', 'benign', 'gap'], provides: ['attacker-ip'], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
