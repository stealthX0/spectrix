/**
 * Web app 3: IDOR enumeration in an access log. One client walks sequential invoice IDs and gets 200s for other
 * customers' invoices. Sequential but harmless traffic (a crawler paging the blog, health checks, an app paginating
 * the user's own list) is the false-positive pool. Count the exposure, name the flaw, fix and detect it.
 */
import { DIFFICULTY } from '../../difficulty';
import { combinedLine } from '../../engines/log';
import { DOC_NETS, PRIVATE_NETS, distinct } from '../../engines/pools';
import { drawBaseTime, parseClf, SEC } from '../../engines/time';
import type { Streams } from '../../rng';
import { plural, table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult , SolverView } from '../../types';
import { ev, multi, single, terminalTask } from '../helpers';

type Decoy = 'crawler' | 'health' | 'paging';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)';
const CRAWLER = 'ExampleBot/2.1 (+https://www.example.com/bot)';
interface Facts { att: string; users: string[]; mon: string; crawler: string; own: number; start: number; n: number; missing: number[]; decoys: Decoy[]; base: number; offset: number; level: Level; org: string; site: string }

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const ips = distinct(5, () => `${f.pick(DOC_NETS)}.${f.int(2, 254)}`);
  const start = f.int(10200, 18800);
  const n = level === 1 ? f.int(6, 8) : level === 2 ? f.int(8, 10) : f.int(10, 12);
  return {
    att: core?.actorIp ?? ips[0], users: ips.slice(1, 4), crawler: ips[4], mon: `${f.pick(PRIVATE_NETS)}.${f.int(5, 50)}`, own: start, start, n, missing: f.sample([...Array(n - 1).keys()].map((i) => start + 1 + i), level === 1 ? 1 : 2),
    decoys: f.sample<Decoy>(['crawler', 'health', 'paging'], Math.max(1, f.int(k.falsePositives[0], k.falsePositives[1]))), base: core?.baseTime ?? drawBaseTime(f), offset: level === 3 ? f.pick([60, 120, -300]) : 0, level,
    org: core?.org ?? f.pick(['Calder Freight', 'Northwind Health', 'Meridian Retail Group', 'Brightwater Credit Union']), site: f.pick(['billing.example.com', 'portal.example.org', 'account.example.net']),
  };
}

interface Q { t: number; seq: number; ip: string; method: string; path: string; status: number; size: number; ua: string; kind: string; node: 'web1' | 'web2' }

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const k = DIFFICULTY[level];
  const Q: Q[] = [];
  let seq = 0;
  let t = fa.base;
  Q.push({ t, seq: seq++, ip: fa.att, method: 'POST', path: '/login', status: 302, size: 0, ua: UA, kind: 'login', node: 'web1' });
  t += n.int(10, 30) * SEC;
  for (let i = 0; i < fa.n; i++) {
    const id = fa.start + i;
    const miss = fa.missing.includes(id);
    Q.push({ t, seq: seq++, ip: fa.att, method: 'GET', path: `/api/invoices/${id}`, status: miss ? 404 : 200, size: miss ? 112 : n.int(1800, 4200), ua: UA, kind: i === 0 ? 'own' : miss ? 'miss' : 'enum', node: i % 2 ? 'web2' : 'web1' });
    t += n.int(1, 3) * SEC;
  }
  const end = t;
  const at = () => fa.base + n.int(0, Math.max(30, Math.floor((end - fa.base) / SEC))) * SEC;
  if (fa.decoys.includes('crawler')) { const t0 = at(); for (let p = 1; p <= 3; p++) Q.push({ t: t0 + p * 2 * SEC, seq: seq++, ip: fa.crawler, method: 'GET', path: `/blog/page/${p}`, status: 200, size: n.int(9000, 15000), ua: CRAWLER, kind: 'crawler', node: 'web1' }); }
  if (fa.decoys.includes('health')) { const t0 = at(); for (let p = 0; p < 3; p++) Q.push({ t: t0 + p * 20 * SEC, seq: seq++, ip: fa.mon, method: 'GET', path: '/health', status: 200, size: 17, ua: 'monitor-probe/1.0', kind: 'health', node: p % 2 ? 'web2' : 'web1' }); }
  if (fa.decoys.includes('paging')) { const t0 = at(); for (let p = 1; p <= 3; p++) Q.push({ t: t0 + p * 3 * SEC, seq: seq++, ip: fa.users[0], method: 'GET', path: `/api/invoices?page=${p}`, status: 200, size: n.int(2500, 6000), ua: 'BillingApp/4.2 (iOS)', kind: 'paging', node: 'web2' }); }
  const nNoise = Math.max(2, Math.min((level === 3 ? 38 : 24) - Q.length, n.int(k.noise[0], k.noise[1])));
  // The first two noise requests come from each of the other customers, so both appear in the log.
  for (let i = 0; i < nNoise; i++) Q.push({ t: at(), seq: seq++, ip: i < 2 ? fa.users[1 + i] : n.pick(fa.users.slice(1)), method: 'GET', path: n.pick(['/', '/account', '/api/invoices?page=1', '/static/app.css', '/help']), status: 200, size: n.int(400, 9000), ua: UA, kind: 'noise', node: n.pick(['web1', 'web2'] as const) });
  Q.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const off = (q: Q) => (fa.offset && q.node === 'web2' ? fa.offset : 0);
  const A = { id: 'A', kind: 'log' as const, title: fa.offset ? `Access log for ${fa.site} (web1 logs UTC; web2 logs local time with offset)` : `Access log for ${fa.site} (UTC)`, source: 'nginx combined log format',
    lines: Q.map((q) => combinedLine(q.ip, q.t, q.method, q.path, q.status, q.size, q.ua, off(q))) };
  const B = { id: 'B', kind: 'table' as const, title: 'API notes and account lookup', source: 'App team wiki and billing database', ordered: false, lines: table(['Item', 'Note'], [
    ['GET /api/invoices/<id>', 'Returns one invoice; customers may only see their own'],
    ['GET /api/invoices?page=N', 'Lists the signed-in customer’s own invoices, paged'],
    [fa.mon, 'Load balancer health checks to /health'],
    ['ExampleBot', 'Approved search crawler for public blog pages'],
    // Account lookups for two signed-in clients, so the table does not single out the enumerating one.
    ...o.shuffle([
      [`Account signed in from ${fa.att}`, `Owns invoice ${fa.own} only`],
      [`Account signed in from ${fa.users[1]}`, `Owns invoices ${fa.start - 1 - (fa.start % 7)} and ${fa.start + fa.n + 3 + (fa.start % 5)}`],
    ]),
  ]) };
  const ownLine = B.lines.findIndex((l) => l.startsWith(`Account signed in from ${fa.att} `)) + 1;
  const aL = (pred: (q: Q) => boolean) => Q.flatMap((q, i) => (pred(q) ? [i + 1] : []));
  const tag = { topic: 'webapp' as const };
  const tasks = [];
  const exposed = Q.filter((q) => q.kind === 'enum').length;
  const misses = Q.filter((q) => q.kind === 'miss').length;

  // Every option is a client that appears in the log: the decoy sources first, then ordinary customers.
  const seen = new Set(Q.map((q) => q.ip));
  const ipOpts = [fa.att, ...[fa.decoys.includes('paging') ? fa.users[0] : '', fa.decoys.includes('crawler') ? fa.crawler : '', fa.decoys.includes('health') ? fa.mon : '', fa.users[1], fa.users[2]].filter((ip) => ip && seen.has(ip))].slice(0, 4);
  tasks.push(single({ ...tag, id: 'client', exhibitRefs: ['A', 'B'], concept: 'idor', prompt: 'Which client is enumerating other customers’ data?',
    options: ipOpts.map((ip) => ({ id: `c-${ip}`, text: ip, why: ip === fa.att ? `Correct: ${ip} requests invoice after invoice in sequence and gets 200s for IDs it does not own.` : ip === fa.crawler ? 'This is the approved crawler paging public blog posts.' : ip === fa.mon ? 'These are load balancer health checks.' : ip === fa.users[0] && fa.decoys.includes('paging') ? 'This client pages through its own invoice list with ?page=, which only returns its own data.' : `${ip} makes ordinary page requests and fetches no invoice by ID.` })),
    correct: `c-${fa.att}`,
    reason: `${fa.att} signs in, fetches its own invoice ${fa.own}, then walks the next IDs one by one within seconds. Every 200 after the first is another customer’s invoice.`,
    takeaway: 'Sequential object IDs from one client with 200s = enumeration.',
    hints: ['Look for a run of /api/invoices/ requests with increasing IDs.', 'Who owns those invoices, per Exhibit B?'],
    evidence: [ev('A', aL((q) => q.ip === fa.att))], plausible: [`c-${ipOpts[1]}`] }, o));

  tasks.push(single({ ...tag, id: 'flaw', exhibitRefs: ['A', 'B'], concept: 'idor', prompt: 'Which vulnerability does this traffic demonstrate?',
    options: [
      { id: 'v-idor', text: 'Insecure direct object reference', why: 'Correct: the API returns objects by ID without checking that they belong to the caller.' },
      { id: 'v-sqli', text: 'SQL injection in the invoice ID', why: 'The IDs are plain numbers; no injection syntax appears.' },
      { id: 'v-brute', text: 'Brute force of the login page', why: 'There is a single successful login; the abuse happens after it.' },
      { id: 'v-xss', text: 'Stored cross-site scripting in invoices', why: 'Nothing in the requests carries script content.' },
    ], correct: 'v-idor',
    reason: 'The server trusts the ID in the URL. Exhibit B says customers may only see their own invoices, but the 200 responses show no ownership check: broken access control (IDOR).',
    takeaway: 'IDOR = object access without an authorization check.',
    hints: ['What changes between requests?', 'What should the server have checked?'],
    evidence: [ev('A', aL((q) => q.kind === 'enum')), ev('B', [3])], plausible: ['v-brute'] }, o));

  tasks.push(terminalTask({ ...tag, id: 'count', exhibitRefs: ['A', 'B'], concept: 'idor', prompt: 'Use the terminal: how many other customers’ invoices did the enumerating client receive?', answer: String(exposed), answerHint: 'a number',
    why: `Count ${fa.att}’s /api/invoices/<id> requests that returned 200, then leave out invoice ${fa.own}, which is its own: ${exposed}. ${misses === 1 ? 'The one request' : `The ${plural(misses, 'request')}`} that returned 404 exposed nothing.`,
    reason: `Of the invoice requests, ${exposed} returned 200 for IDs that are not ${fa.own}; ${misses} returned 404 because no such invoice exists. Each 200 is a disclosure to report.`,
    takeaway: 'Scope the exposure: count successful responses for objects the client does not own.',
    hints: ["Find the client first, then: grep '<client IP> - ' exhibit_a.txt | grep '/api/invoices/' | grep '\" 200 ' | wc -l", 'Then subtract any invoice that Exhibit B says the client’s own account owns.'],
    evidence: [ev('A', aL((q) => q.kind === 'enum' || q.kind === 'miss' || q.kind === 'own')), ev('B', [ownLine])], plausible: [String(exposed + 1)] }));

  const allD: Decoy[] = ['crawler', 'health', 'paging'];
  // A decoy that is not in this log is offered under the address of a customer who IS in the log (users[1], users[2]),
  // so the option cannot be dismissed just because its address appears nowhere: the candidate must check the traffic.
  const has = (d: Decoy) => fa.decoys.includes(d);
  const dText: Record<Decoy, string> = {
    crawler: `${has('crawler') ? fa.crawler : fa.users[2]} requesting /blog/page/1, 2, 3`,
    health: `${fa.mon} requesting /health repeatedly`,
    paging: `${has('paging') ? fa.users[0] : fa.users[1]} requesting /api/invoices?page=1, 2, 3`,
  };
  tasks.push(multi({ ...tag, id: 'benign', exhibitRefs: ['A', 'B'], concept: 'false-positive-triage', prompt: `A sequential-request rule also fired on other traffic. Which of it is expected? Select ${fa.decoys.length}.`,
    options: [
      ...fa.decoys.map((d) => ({ id: `b-${d}`, text: dText[d], why: `Correct: Exhibit B explains it (${d === 'crawler' ? 'the approved crawler on public pages' : d === 'health' ? 'load balancer health checks' : 'paging through the customer’s own list'}).` })),
      { id: 'b-att', text: `${fa.att} requesting /api/invoices/${fa.start + 1}, ${fa.start + 2}, …`, why: 'These are other customers’ invoices; nothing allows that.' },
      ...allD.filter((d) => !fa.decoys.includes(d)).slice(0, 3 - fa.decoys.length).map((d) => ({ id: `b-${d}`, text: dText[d], why: `Exhibit A contains no “${dText[d]}” traffic.` })),
    ], correct: fa.decoys.map((d) => `b-${d}`),
    reason: 'Crawlers, health checks and paginated lists are sequential by nature. What matters is whose data comes back: public pages and the caller’s own list are fine; other customers’ objects are not.',
    takeaway: 'Sequential is not suspicious; unauthorized objects are.',
    hints: ['Match each source or path to Exhibit B.', 'Does the traffic really appear in Exhibit A?'],
    evidence: [ev('A', aL((q) => fa.decoys.includes(q.kind as Decoy)))], plausible: ['b-att'] }, o));

  tasks.push(single({ ...tag, id: 'fix', exhibitRefs: ['B'], concept: 'idor', prompt: 'What fixes the root cause?',
    options: [
      { id: 'f-authz', text: 'Check invoice ownership on every request', why: 'Correct: the server must confirm the signed-in customer owns the requested invoice before returning it.' },
      { id: 'f-guid', text: 'Replace numeric invoice IDs with random GUIDs', why: 'Unguessable IDs slow enumeration but leaked IDs still work: obscurity, not a fix.' },
      { id: 'f-rate', text: 'Rate-limit the invoice API to ten requests a minute', why: 'Rate limiting slows the attacker but still serves other customers’ data.' },
      { id: 'f-waf', text: 'Add a WAF rule that blocks sequential numeric IDs', why: 'Attackers can skip or shuffle IDs; the missing check remains.' },
    ], correct: 'f-authz',
    reason: 'IDOR exists because authorization is missing on object access. Random IDs, rate limits and WAF rules can reduce exploitation, but only a server-side ownership check removes the flaw.',
    takeaway: 'Authorize every object access on the server.',
    hints: ['Which option would stop a single request for someone else’s invoice?', 'Obscurity is not access control.'],
    evidence: [ev('B', [3])], plausible: ['f-guid'] }, o));

  tasks.push(single({ ...tag, id: 'detect', exhibitRefs: ['A'], concept: 'idor', prompt: 'Which detection would catch this abuse in the future?',
    options: [
      { id: 'd-distinct', text: 'Alert on many distinct invoice IDs per session', why: 'Correct: a normal customer touches a few of their own invoices; a fast run of distinct IDs from one session is enumeration.' },
      { id: 'd-404', text: 'Alert on any single 404 from the API', why: 'Single 404s are common and say little; most of this attack returned 200.' },
      { id: 'd-login', text: 'Alert on every successful login', why: 'That alerts on all customers and misses what happens after login.' },
      { id: 'd-size', text: 'Alert when any API response is larger than 10 MB in size', why: 'Each invoice is small; size thresholds would not fire.' },
    ], correct: 'd-distinct',
    reason: 'Behaviour per session separates abuse from use: legitimate customers request a handful of their own objects, while enumeration produces many distinct IDs in a short time.',
    takeaway: 'Detect enumeration by distinct objects per session.',
    hints: ['What does a normal customer’s traffic look like?', 'Which option counts per client?'],
    evidence: [ev('A', aL((q) => q.ip === fa.att))], plausible: ['d-404'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'web-idor', title: ph.pick(['Invoice API enumeration', 'Customers seeing each other’s data?', 'Sequential requests to the billing API', 'Broken access control in the logs']),
    intro: ph.pick(['A customer reported seeing an invoice that was not theirs.', 'A sequential-request rule fired on the billing API.', 'The privacy team asked whether any invoices were exposed.', 'A bug bounty report claims invoice IDs can be guessed.']),
    context: ph.pick([`${fa.org} runs its billing portal on two web nodes behind a load balancer.`, `${fa.org} must report every exposed customer record to the privacy team.`, `${fa.org} publishes a blog that an approved crawler indexes.`]),
    variant: `n-${fa.n}`, artifacts: [A, B], tasks,
    walkthrough: [
      { text: `${fa.att} signs in, fetches invoice ${fa.own}, then walks the following IDs.`, evidenceRefs: [ev('A', aL((q) => q.ip === fa.att))] },
      { text: `${exposed} other invoices came back with 200; ${plural(misses, 'ID')} returned 404.`, evidenceRefs: [ev('A', aL((q) => q.kind === 'enum'))] },
      { text: 'The other sequential traffic (crawler pages, health checks, own-list paging) is explained by Exhibit B.' },
      { text: 'Candidates lose points by counting the client’s own invoice or by choosing random IDs as the fix.' },
    ],
    meta: { falsePositives: fa.decoys.length, mixedFormat: fa.offset !== 0 },
    fingerprint: ['web-idor', fa.att, String(fa.start), fa.site],
  };
}

function solve(seg: SolverView): SolverResult {
  const [A, B] = seg.artifacts;
  const reqs = A.lines.map((l) => { const m = /^(\S+) - - \[([^\]]+)\] "(\S+) (\S+) HTTP\/1\.1" (\d+) (\d+) "[^"]*" "([^"]*)"$/.exec(l)!; return { ip: m[1], t: parseClf(m[2])!, path: m[4], status: Number(m[5]), ua: m[7] }; });
  const notes = B.lines.slice(2).join('\n');
  const byIp = new Map<string, number[]>();
  for (const q of reqs) { const m = /^\/api\/invoices\/(\d+)$/.exec(q.path); if (m) byIp.set(q.ip, [...(byIp.get(q.ip) ?? []), Number(m[1])]); }
  const enumIps = [...byIp.entries()].filter(([, ids]) => new Set(ids).size >= 5);
  if (enumIps.length !== 1) return { keys: {}, problems: ['expected one enumerating client'] };
  const att = enumIps[0][0];
  // Invoices the enumerating client's own account owns (account lookup in Exhibit B).
  const ownRow = B.lines.find((l) => l.startsWith(`Account signed in from ${att} `)) ?? '';
  const owned = new Set([...ownRow.replace(/^Account signed in from \S+/, '').matchAll(/\d{4,}/g)].map((m) => Number(m[0])));
  const exposed = reqs.filter((q) => { const m = /^\/api\/invoices\/(\d+)$/.exec(q.path); return q.ip === att && q.status === 200 && !!m && !owned.has(Number(m[1])); }).length;
  if (!owned.size) return { keys: {}, problems: ['no ownership record for the enumerating client'] };
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const cl = t('client'); if (cl) keys.client = { ids: cl.options.filter((op) => op.text === att).map((op) => op.id) };
  const pick = (id: string, re: RegExp) => { const x = t(id); if (x) keys[id] = { ids: x.options.filter((op) => re.test(op.text)).map((op) => op.id) }; };
  // Object returned by ID without an ownership check = IDOR; the fix is a server-side ownership check; the detection
  // counts distinct objects per session.
  pick('flaw', /^Insecure direct object reference$/);
  if (t('count')) keys.count = { text: String(exposed) };
  const be = t('benign');
  if (be) keys.benign = { ids: be.options.filter((op) => { const ip = op.text.split(' ')[0]; if (ip === att) return false; const mine = reqs.filter((q) => q.ip === ip); if (/\/blog\/page/.test(op.text)) return mine.some((q) => q.path.startsWith('/blog/page/') && /ExampleBot/.test(q.ua)); if (/\/health/.test(op.text)) return mine.some((q) => q.path === '/health') && notes.includes(ip); return mine.some((q) => /\?page=2/.test(q.path)); }).map((op) => op.id) };
  pick('fix', /^Check invoice ownership on every request$/);
  pick('detect', /distinct invoice IDs per session/);
  return { keys, problems: [] };
}

export const idor: PbqTemplate<Facts> = {
  id: 'web-idor', version: 5, topic: 'webapp', domain: 'Vulnerability Management', name: 'IDOR enumeration in access logs',
  concepts: ['idor', 'false-positive-triage'],
  variants: ['n-6', 'n-7', 'n-8', 'n-9', 'n-10', 'n-11', 'n-12'], provides: [], accepts: [],
  drawFacts, build, solve,
};
