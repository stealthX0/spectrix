/**
 * Web app 3: IDOR enumeration in an exam-sized access log. One client signs in and walks sequential invoice IDs,
 * getting 200s for other customers' invoices. Sequential but harmless traffic (a business account working through its
 * own bills, a crawler paging the blog, health checks, an app paginating the user's own list) is the false-positive
 * pool. Exhibit B is the billing lookup (accounts, where they signed in from, and which invoices they own); the API
 * register (reference) says who may see what, which sources are expected and what the sign-in export covers. The anchor
 * is the sequential-request rule firing on a second client: it fetched invoices its account does not own (plain), its
 * business account owns every one (benign), or (L3 gap) it signed in before the export starts, so its account is not
 * known: check the API audit log.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells, combinedLine } from '../../engines/log';
import { DOC_NETS, PRIVATE_NETS } from '../../engines/pools';
import { drawBaseTime, dt, MIN, parseClf, SEC } from '../../engines/time';
import type { Streams } from '../../rng';
import { plural, table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, multi, referenceExhibit, single, terminalTask, type Opt } from '../helpers';

type Decoy = 'crawler' | 'health' | 'paging';
type Variant = 'plain' | 'benign' | 'gap';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)';
const CRAWLER = 'ExampleBot/2.1 (+https://www.example.com/bot)';
interface Facts {
  kind: Variant; att: string; x: string; ap: string; users: string[]; mon: string; crawler: string; start: number; n: number; missing: number[]; xStart: number; xN: number; apStart: number;
  decoys: Decoy[]; base: number; offset: number; level: Level; org: string; site: string; acc: string[];
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const drawn: Variant = level === 1 ? 'plain' : level === 2 ? (f.chance(0.1) ? 'benign' : 'plain') : f.weighted<Variant>([['benign', 0.17], ['gap', 0.3], ['plain', 0.53]]);
  const kind: Variant = core ? 'plain' : drawn;
  const used = new Set<string>();
  const ip = () => { let a: string; do a = `${f.pick(DOC_NETS)}.${f.int(2, 254)}`; while (used.has(a)); used.add(a); return a; };
  const att = core?.actorIp ?? ip(); used.add(att);
  const start = f.int(10200, 18800);
  const n = level === 1 ? f.int(6, 8) : level === 2 ? f.int(6, 7) : f.int(6, 7);
  const accSet = new Set<string>();
  const acc = () => { let a: string; do a = `ACC-${f.int(20100, 48900)}`; while (accSet.has(a)); accSet.add(a); return a; };
  return {
    kind, att, x: ip(), ap: ip(), users: Array.from({ length: 6 }, ip), crawler: ip(), mon: `${f.pick(PRIVATE_NETS)}.${f.int(5, 50)}`, start, n,
    missing: f.sample([...Array(n - 1).keys()].map((i) => start + 1 + i), level === 1 ? 1 : 2),
    xStart: start + f.int(400, 900), xN: f.int(4, 5), apStart: start + f.int(1200, 2000),
    // The business account's own bills are always one expected sequence, so the other decoys make up the rest.
    decoys: f.sample<Decoy>(['crawler', 'health', 'paging'], Math.max(0, f.int(k.falsePositives[0], k.falsePositives[1]) - 1)), base: core?.baseTime ?? drawBaseTime(f), offset: level === 3 ? f.pick([60, 120, -300]) : 0, level,
    org: core?.org ?? f.pick(['Calder Freight', 'Northwind Health', 'Meridian Retail Group', 'Brightwater Credit Union']), site: f.pick(['billing.example.com', 'portal.example.org', 'account.example.net']),
    acc: Array.from({ length: 20 }, acc),
  };
}

interface Q { t: number; seq: number; ip: string; method: string; path: string; status: number; size: number; ua: string; kind: string; node: 'web1' | 'web2' }
const VERDICT = {
  escalate: 'Escalate: it got invoices its account does not own',
  close: 'Close: its business account owns every invoice it got',
  unknown: 'Cannot tell yet: its account is not in the sign-in data',
  seq: 'Escalate: sequential IDs from one client always mean abuse',
  miss: 'Close: the 404s show its guesses mostly failed to land',
  login: 'Close: the client had signed in, so access was allowed',
} as const;
type VKey = keyof typeof VERDICT;

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const kind = fa.kind; const benign = kind === 'benign'; const gapK = kind === 'gap';
  const nOpts = level === 1 ? 4 : level === 2 ? 5 : 6;
  const Q: Q[] = [];
  let seq = 0;
  const T0 = fa.base;
  const span = level === 1 ? 20 : level === 2 ? 35 : 50;
  const at = () => T0 + n.int(0, span * 60 - 1) * SEC;
  const push = (q: Omit<Q, 'seq'>) => { const x = { ...q, seq: seq++ }; Q.push(x); return x; };
  const node = (): 'web1' | 'web2' => (level === 3 ? n.pick(['web1', 'web2'] as const) : 'web1');
  // The enumerating client: signs in, fetches its own invoice, then walks the next IDs.
  let t = T0 + n.int(2, 6) * MIN;
  push({ t, ip: fa.att, method: 'POST', path: '/login', status: 302, size: 0, ua: UA, kind: 'login', node: 'web1' });
  t += n.int(10, 30) * SEC;
  const walk: Q[] = [];
  for (let i = 0; i < fa.n; i++) {
    const id = fa.start + i;
    const miss = fa.missing.includes(id);
    walk.push(push({ t, ip: fa.att, method: 'GET', path: `/api/invoices/${id}`, status: miss ? 404 : 200, size: miss ? 112 : n.int(1800, 4200), ua: UA, kind: i === 0 ? 'own' : miss ? 'miss' : 'enum', node: i % 2 && level === 3 ? 'web2' : 'web1' }));
    t += n.int(1, 3) * SEC;
  }
  // The flagged client: walks invoice IDs too (other customers' in plain; its business account's own in benign and gap).
  let tx = T0 + n.int(span * 0.4, span * 0.7) * MIN;
  if (!gapK) { push({ t: tx - n.int(20, 50) * SEC, ip: fa.x, method: 'POST', path: '/login', status: 302, size: 0, ua: UA, kind: 'xlogin', node: 'web1' }); }
  const xWalk: Q[] = [];
  for (let i = 0; i < fa.xN; i++) { xWalk.push(push({ t: tx, ip: fa.x, method: 'GET', path: `/api/invoices/${fa.xStart + i}`, status: 200, size: n.int(1800, 4200), ua: UA, kind: 'x', node: node() })); tx += n.int(2, 5) * SEC; }
  // A business account working through its own bills (expected).
  let ta = T0 + n.int(span * 0.1, span * 0.3) * MIN;
  push({ t: ta - n.int(20, 50) * SEC, ip: fa.ap, method: 'POST', path: '/login', status: 302, size: 0, ua: 'BillingApp/4.2 (Windows)', kind: 'aplogin', node: 'web1' });
  const apN = level === 1 ? 3 : 4;
  const apWalk: Q[] = [];
  for (let i = 0; i < apN; i++) { apWalk.push(push({ t: ta, ip: fa.ap, method: 'GET', path: `/api/invoices/${fa.apStart + i}`, status: 200, size: n.int(1800, 4200), ua: 'BillingApp/4.2 (Windows)', kind: 'ap', node: node() })); ta += n.int(3, 8) * SEC; }
  const has = (d: Decoy) => fa.decoys.includes(d);
  if (has('crawler')) { const t0 = at(); for (let p = 1; p <= 3; p++) push({ t: t0 + p * 2 * SEC, ip: fa.crawler, method: 'GET', path: `/blog/page/${p}`, status: 200, size: n.int(9000, 15000), ua: CRAWLER, kind: 'crawler', node: 'web1' }); }
  if (has('health')) { const t0 = at(); for (let p = 0; p < 3; p++) push({ t: t0 + p * 20 * SEC, ip: fa.mon, method: 'GET', path: '/health', status: 200, size: 17, ua: 'monitor-probe/1.0', kind: 'health', node: p % 2 && level === 3 ? 'web2' : 'web1' }); }
  if (has('paging')) { const t0 = at(); for (let p = 1; p <= 3; p++) push({ t: t0 + p * 3 * SEC, ip: fa.users[0], method: 'GET', path: `/api/invoices?page=${p}`, status: 200, size: n.int(2500, 6000), ua: 'BillingApp/4.2 (iOS)', kind: 'paging', node: node() }); }
  // Ordinary customers: each signs in once, then browses (one fetches one of its own invoices).
  const target = level === 1 ? n.int(18, 23) : level === 2 ? n.int(45, 50) : n.int(66, 72);
  const custs = fa.users.slice(1, level === 1 ? 3 : 6);
  const own2 = fa.start + fa.n + 40 + (fa.start % 17);
  custs.forEach((u, i) => { const t0 = at(); push({ t: t0, ip: u, method: 'POST', path: '/login', status: 302, size: 0, ua: UA, kind: 'ulogin', node: 'web1' }); if (i === 0) push({ t: t0 + n.int(10, 40) * SEC, ip: u, method: 'GET', path: `/api/invoices/${own2}`, status: 200, size: n.int(1800, 4200), ua: UA, kind: 'uown', node: node() }); });
  while (Q.length < target) {
    const u = n.pick(custs);
    const first = Q.find((q) => q.ip === u)!.t;
    push({ t: first + n.int(15, 600) * SEC, ip: u, method: 'GET', path: n.pick(['/', '/account', '/api/invoices?page=1', '/static/app.css', '/help', '/account/settings']), status: 200, size: n.int(400, 9000), ua: UA, kind: 'noise', node: node() });
  }
  Q.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const off = (q: Q) => (fa.offset && q.node === 'web2' ? fa.offset : 0);
  const A = { id: 'A', kind: 'log' as const, title: fa.offset ? `Access log for ${fa.site} (web1 logs UTC; web2 logs local time with its offset)` : `Access log for ${fa.site} (UTC)`, source: 'nginx combined log format',
    lines: Q.map((q) => combinedLine(q.ip, q.t, q.method, q.path, q.status, q.size, q.ua, off(q))) };
  const aL = (pred: (q: Q) => boolean) => Q.flatMap((q, i) => (pred(q) ? [i + 1] : []));
  const L = (q: Q) => Q.indexOf(q) + 1;

  // Exhibit B: the billing lookup. The sign-in export starts four hours before the log.
  const S = T0 - 240 * MIN;
  const hmS = dt(S).slice(11, 16);
  const signIn = (ip: string) => { const q = Q.find((x) => x.ip === ip && x.method === 'POST'); return q ? dt(q.t).slice(11, 19) : ''; };
  const [aAtt, aX, aAp, aBiz, ...aRest] = fa.acc;
  const exposedQ = walk.filter((q) => q.kind === 'enum');
  // Owners of the invoices the enumerating client received: customers who did not sign in today, and two who did.
  const owners = exposedQ.map((q, i) => ({ id: Number(q.path.split('/').pop()), acc: aRest[i] }));
  const nextAcc = (() => { let k = owners.length; return () => aRest[k++]; })();
  const range = (a: number, b: number) => `${a}-${b}`;
  type BRow = { acc: string; type: string; from: string; at: string; owns: string; tag: string };
  const bRows: BRow[] = [
    { acc: aAtt, type: 'Personal', from: fa.att, at: signIn(fa.att), owns: String(fa.start), tag: 'att' },
    ...(gapK ? [] : [{ acc: aX, type: benign ? 'Business' : 'Personal', from: fa.x, at: signIn(fa.x), owns: benign ? range(fa.xStart, fa.xStart + fa.xN + 6) : String(fa.xStart - 37), tag: 'x' }]),
    { acc: aAp, type: 'Business', from: fa.ap, at: signIn(fa.ap), owns: range(fa.apStart, fa.apStart + apN + 8), tag: 'ap' },
    // A business account with no sign-in since the export began: in plain it owns the flagged client's invoices' range
    // only partly (never all), in benign and gap the range the flagged client walked.
    { acc: aBiz, type: 'Business', from: `(no sign-in since ${hmS})`, at: '', owns: benign ? range(fa.xStart + 300, fa.xStart + 320) : gapK ? range(fa.xStart, fa.xStart + fa.xN + 6) : range(fa.xStart + 1, fa.xStart + fa.xN + 5), tag: 'biz' },
    ...custs.map((u, i) => ({ acc: nextAcc(), type: 'Personal', from: u, at: signIn(u), owns: i === 0 ? String(own2) : String(own2 + 5 + i), tag: 'user' })),
    ...(has('paging') ? [{ acc: nextAcc(), type: 'Personal', from: fa.users[0], at: dt(Q.find((q) => q.ip === fa.users[0])!.t - n.int(60, 300) * SEC).slice(11, 19), owns: String(own2 + 11), tag: 'paging' }] : []),
  ];
  // The owners of the invoices the enumerating client received did not sign in since the export began.
  owners.forEach((x) => bRows.push({ acc: x.acc, type: 'Personal', from: `(no sign-in since ${hmS})`, at: '', owns: String(x.id), tag: 'owner' }));
  // In plain the flagged client's invoices belong to other customers (the business account above owns all but the first).
  if (kind === 'plain') bRows.push({ acc: nextAcc(), type: 'Personal', from: `(no sign-in since ${hmS})`, at: '', owns: String(fa.xStart), tag: 'owner' });
  const bShown = o.shuffle(bRows);
  const B = { id: 'B', kind: 'table' as const, title: `Billing lookup: accounts signed in since ${hmS} UTC, and owners of the invoices in the log`, source: 'Billing database', ordered: false,
    lines: table(['Account', 'Type', 'Signed in from', 'Sign-in (UTC)', 'Invoices owned'], bShown.map((b) => [b.acc, b.type, b.from, b.at || '-', b.owns])) };
  const bL = (pred: (b: BRow) => boolean) => bShown.flatMap((b, i) => (pred(b) ? [i + 3] : []));

  // Reference: the API register.
  const regRows: string[][] = [
    ['GET /api/invoices/<id>', 'Returns one invoice; an account may only see invoices it owns'],
    ['GET /api/invoices?page=N', 'Lists the signed-in account’s own invoices, paged'],
    ['Business accounts', 'Own many invoices (one per supplier bill) and often fetch them in a row'],
    [fa.mon, 'Load balancer health checks to /health'],
    ['ExampleBot', 'Approved search crawler for public /blog pages'],
    ['Sign-in data (Exhibit B)', `Exported from the identity provider: sign-ins since ${hmS} UTC only`],
    ['API audit log', 'Records the account behind every API call; kept 90 days'],
    ...(level === 3 ? [['web2', `Logs local time (UTC${fa.offset < 0 ? '-' : '+'}${String(Math.abs(fa.offset) / 60).padStart(2, '0')}00)`]] : []),
    ['Rate limit', '600 requests a minute per client'],
    ['Privacy team', 'Must be told of every exposed invoice within 72 hours'],
  ];
  const R = referenceExhibit({ id: 'C', title: 'API register: access rules, known sources and log sources', source: 'App team wiki', columns: ['Item', 'Note'], rows: regRows });
  const RI = R.id;
  const rL = (item: string) => { const j = regRows.findIndex((x) => x[0] === item); return j < 0 ? [] : [j + 3]; };
  const tag = { topic: 'webapp' as const };
  const tasks: Task[] = [];
  const pickOpts = (key: Opt, others: Opt[], must: string[] = []) => o.shuffle([key, ...others.filter((x) => must.includes(x.id)), ...o.shuffle(others.filter((x) => !must.includes(x.id)))].slice(0, nOpts));
  const exposed = exposedQ.length;
  const misses = walk.filter((q) => q.kind === 'miss').length;
  const X = fa.x;
  const xFirst = xWalk[0];
  const xIds = `${fa.xStart}-${fa.xStart + fa.xN - 1}`;

  // 1. the sequential-request alert on X (anchor)
  const vKey: VKey = benign ? 'close' : gapK ? 'unknown' : 'escalate';
  const vWhy: Record<VKey, string> = {
    escalate: vKey === 'escalate' ? `Correct (IR-4): ${X}’s account ${aX} owns none of invoices ${xIds} (Exhibit B), yet each came back with 200.` : benign ? `${X}’s business account ${aX} owns invoices ${xIds}, so nothing was exposed.` : `${X} is not in the sign-in data, so whose account it used is not known yet.`,
    close: vKey === 'close' ? `Correct (BN-1, BN-3): ${X} signed in as business account ${aX}, which owns invoices ${xIds} (Exhibit B), and Exhibit ${RI} says business accounts fetch their bills in a row.` : gapK ? `The business account that owns them has no sign-in recorded in the export, and nothing ties ${X} to it.` : `${X} signed in as ${aX}, a personal account that owns none of those invoices.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): ${X} has no row in Exhibit B, whose sign-in data starts at ${hmS} UTC (Exhibit ${RI}); it may be the business account that owns ${xIds}, or not.` : `${X}’s sign-in is in Exhibit B, so its account is known.`,
    seq: 'Sequential is not suspicious by itself; whose invoices came back decides it.',
    miss: 'Every one of its requests returned 200; nothing failed.',
    login: 'Signing in proves who the client is, not that every invoice is theirs.',
  };
  const vPl = benign ? ['v-seq', 'v-escalate'] : gapK ? ['v-close', 'v-escalate'] : ['v-login', 'v-close'];
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', 'B', RI], concept: 'idor', rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'AN-2'] : ['IR-4'],
    prompt: `The sequential-request rule fired on ${X}, first request at line ${L(xFirst)} of Exhibit A. How should it be handled?`,
    options: pickOpts({ id: `v-${vKey}`, text: VERDICT[vKey], why: vWhy[vKey] }, (Object.keys(VERDICT) as VKey[]).filter((k) => k !== vKey).map((k) => ({ id: `v-${k}`, text: VERDICT[k], why: vWhy[k] })), vPl), correct: `v-${vKey}`,
    reason: benign ? `${X} signed in as business account ${aX}, which owns invoices ${xIds} (Exhibit B); business accounts fetch their bills in a row (Exhibit ${RI}). Close it and note why.`
      : gapK ? `${X} fetched invoices ${xIds}, but it has no sign-in row in Exhibit B, which only covers sign-ins since ${hmS} UTC (Exhibit ${RI}). Its account is unknown, so whether these were its own invoices is unknown.`
        : `${X} signed in as ${aX}, which owns none of invoices ${xIds} (Exhibit B); an account may only see its own invoices (Exhibit ${RI}). Each 200 exposed another customer’s invoice.`,
    takeaway: 'Sequential is not the question; whose objects came back is.',
    hints: [`Find ${X} in Exhibit B.`, `Who owns invoices ${xIds}?`],
    evidence: [ev('A', [L(xFirst), L(xWalk[xWalk.length - 1])]), ...(gapK ? [ev('B', bL((b) => b.tag === 'biz'))] : [ev('B', bL((b) => b.tag === 'x'))]), ev(RI, gapK ? rL('Sign-in data (Exhibit B)') : benign ? rL('Business accounts') : rL('GET /api/invoices/<id>'))],
    plausible: vPl }, o));

  // 2. the unknown account (L3 gap)
  if (gapK) {
    const G: Opt[] = [
      { id: 'g-audit', text: 'Check the API audit log for the account behind those calls', why: `Correct (AN-2): Exhibit ${RI} says the API audit log records the account behind every API call.` },
      { id: 'g-close', text: 'Close it: the business account most likely made those calls', why: 'Violates AN-1: a guess is not evidence; nothing ties the client to that account yet.' },
      { id: 'g-esc', text: 'Report every invoice it fetched to the privacy team as exposed', why: 'The invoices may be its own; one independent check settles it first.' },
      { id: 'g-ask', text: 'Email the business account and ask whether those calls were them', why: 'If the client is an attacker, asking the victim proves nothing; the audit log does.' },
      { id: 'g-block', text: `Block ${X} at the firewall and then close the alert as done`, why: 'Blocking does not tell you whether invoices were exposed, which must be reported.' },
      { id: 'g-rate', text: 'Lower the API rate limit for everyone and close the alert as handled', why: 'The rate limit was never reached; it does not answer whose invoices these were.' },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `How should the team settle the alert on ${X}?`, options: o.shuffle(G), correct: 'g-audit',
      reason: `The sign-in data in Exhibit B starts at ${hmS} UTC, so ${X}’s earlier sign-in is not in it. The API audit log (Exhibit ${RI}) records the account behind each call, which decides whether invoices ${xIds} were its own.`,
      takeaway: 'When one source goes blind, settle it with an independent one.',
      hints: [`Why is ${X} missing from Exhibit B?`, `Which source in Exhibit ${RI} records the account per call?`],
      evidence: [ev('A', [L(xFirst)]), ev(RI, [...rL('Sign-in data (Exhibit B)'), ...rL('API audit log')])], plausible: ['g-close', 'g-esc'] }, o));
  }

  // 3. whose invoice did the enumerating client receive (A + B)
  const pick = exposedQ[n.int(0, exposedQ.length - 1)];
  const pickId = Number(pick.path.split('/').pop());
  const ownerOf = owners.find((x) => x.id === pickId)!.acc;
  const accOpts: Opt[] = [
    { id: `w-${ownerOf}`, text: ownerOf, why: `Correct: Exhibit B lists invoice ${pickId} under ${ownerOf}.` },
    { id: `w-${aAtt}`, text: aAtt, why: `${aAtt} is the account ${fa.att} signed in as; it owns only invoice ${fa.start}.` },
    { id: `w-${aAp}`, text: aAp, why: `${aAp} is a business account, but its invoices are in another range.` },
    { id: `w-${aBiz}`, text: aBiz, why: `${aBiz} owns a different range of invoices.` },
    ...bShown.filter((b) => (b.tag === 'user' || b.tag === 'owner') && b.acc !== ownerOf).map((b) => ({ id: `w-${b.acc}`, text: b.acc, why: `${b.acc} owns ${b.owns}, not ${pickId}.` })),
  ];
  tasks.push(single({ ...tag, id: 'owner', exhibitRefs: ['A', 'B'], concept: 'idor', prompt: `Whose invoice did ${fa.att} receive on line ${L(pick)} of Exhibit A?`,
    options: pickOpts(accOpts[0], accOpts.slice(1), [`w-${aAtt}`]), correct: `w-${ownerOf}`,
    reason: `Line ${L(pick)} returned invoice ${pickId} with 200; Exhibit B lists ${pickId} under ${ownerOf}, not under the account ${fa.att} signed in as.`,
    takeaway: 'Name the customer whose data was exposed: that is who must be told.',
    hints: [`Which invoice ID is on line ${L(pick)}?`, 'Find that ID in the Invoices owned column.'],
    evidence: [ev('A', [L(pick)]), ev('B', bL((b) => b.acc === ownerOf))], plausible: [`w-${aAtt}`] }, o));

  // 4. count the exposure (terminal; L1 and L2)
  if (level < 3) tasks.push(terminalTask({ ...tag, id: 'count', exhibitRefs: ['A', 'B'], concept: 'idor', prompt: `Use the terminal: how many other customers’ invoices did ${fa.att} receive?`, answer: String(exposed), answerHint: 'a number',
    why: `Count ${fa.att}’s /api/invoices/<id> requests that returned 200, then leave out invoice ${fa.start}, which its own account owns: ${exposed}. ${misses === 1 ? 'The one request' : `The ${plural(misses, 'request')}`} that returned 404 exposed nothing.`,
    reason: `Of the invoice requests, ${exposed} returned 200 for IDs that are not ${fa.start}; ${misses} returned 404 because no such invoice exists. Each 200 is a disclosure to report.`,
    takeaway: 'Scope the exposure: count successful responses for objects the client does not own.',
    hints: [`grep '${fa.att} - ' exhibit_a.txt | grep '/api/invoices/' | grep '" 200 ' | wc -l`, 'Then subtract the invoice that Exhibit B says the client’s own account owns.'],
    evidence: [ev('A', walk.map(L)), ev('B', bL((b) => b.tag === 'att'))], plausible: [String(exposed + 1)] }));

  // 5. which other sequential traffic is expected (the flagged client is left out)
  const allD: Decoy[] = ['crawler', 'health', 'paging'];
  const dText: Record<Decoy, string> = {
    crawler: `${has('crawler') ? fa.crawler : custs[0]} requesting /blog/page/1, 2, 3`,
    health: `${fa.mon} requesting /health repeatedly`,
    paging: `${has('paging') ? fa.users[0] : custs[1]} requesting /api/invoices?page=1, 2, 3`,
  };
  const dWhy: Record<Decoy, string> = { crawler: 'the approved crawler on public blog pages', health: 'load balancer health checks', paging: 'paging through the account’s own list' };
  tasks.push(multi({ ...tag, id: 'benign', exhibitRefs: ['A', RI], concept: 'false-positive-triage', prompt: `Apart from ${X}, the rule fired on other sequential traffic. Which of it is expected? Select ${fa.decoys.length + 1}.`,
    options: o.shuffle([
      ...fa.decoys.map((d) => ({ id: `b-${d}`, text: dText[d], why: `Correct: Exhibit ${RI} explains it (${dWhy[d]}).` })),
      { id: 'b-ap', text: `${fa.ap} requesting /api/invoices/${fa.apStart}, ${fa.apStart + 1}, …`, why: `Correct: ${fa.ap} signed in as business account ${aAp}, which owns those invoices (Exhibit B), and business accounts fetch their bills in a row (Exhibit ${RI}).` },
      { id: 'b-att', text: `${fa.att} requesting /api/invoices/${fa.start + 1}, ${fa.start + 2}, …`, why: 'These are other customers’ invoices; nothing allows that.' },
      ...allD.filter((d) => !has(d)).map((d) => ({ id: `b-${d}`, text: dText[d], why: `Exhibit A contains no “${dText[d]}” traffic.` })),
    ]), correct: [...fa.decoys.map((d) => `b-${d}`), 'b-ap'],
    reason: `Crawlers, health checks, paginated lists and business accounts working through their own bills are sequential by nature (Exhibit ${RI}). What matters is whose data comes back: public pages and the caller’s own invoices are fine; other customers’ invoices are not.`,
    takeaway: 'Sequential is not suspicious; unauthorized objects are.',
    hints: [`Match each source or path to Exhibit ${RI}.`, 'Does the traffic really appear in Exhibit A?'],
    evidence: [ev('A', [...fa.decoys.map((d) => aL((q) => q.kind === d)[0]), L(apWalk[0])]), ev(RI, [...(has('crawler') ? rL('ExampleBot') : []), ...(has('health') ? rL(fa.mon) : []), ...(has('paging') ? rL('GET /api/invoices?page=N') : []), ...rL('Business accounts')])],
    plausible: ['b-att'] }, o));

  // 6. the flaw
  const V: Opt[] = [
    { id: 'v-idor', text: 'Insecure direct object reference', why: 'Correct: the API returns objects by ID without checking that they belong to the caller.' },
    { id: 'v-sqli', text: 'SQL injection in the invoice ID', why: 'The IDs are plain numbers; no injection syntax appears.' },
    { id: 'v-brute', text: 'Brute force of the login page', why: 'There is a single successful login; the abuse happens after it.' },
    { id: 'v-xss', text: 'Stored cross-site scripting in invoices', why: 'Nothing in the requests carries script content.' },
    { id: 'v-csrf', text: 'Cross-site request forgery on the API', why: 'The client makes its own requests; no other site is involved.' },
    { id: 'v-ssrf', text: 'Server-side request forgery via IDs', why: 'The server fetches nothing on the client’s behalf; it returns stored invoices.' },
  ];
  tasks.push(single({ ...tag, id: 'flaw', exhibitRefs: ['A', RI], concept: 'idor', prompt: `Which vulnerability does ${fa.att}’s traffic demonstrate?`,
    options: pickOpts(V[0], V.slice(1), ['v-brute']), correct: 'v-idor',
    reason: `The server trusts the ID in the URL. Exhibit ${RI} says an account may only see invoices it owns, but the 200 responses show no ownership check: broken access control (IDOR).`,
    takeaway: 'IDOR = object access without an authorization check.',
    hints: ['What changes between requests?', 'What should the server have checked?'],
    evidence: [ev('A', [L(exposedQ[0])]), ev(RI, rL('GET /api/invoices/<id>'))], plausible: ['v-brute'] }, o));

  // 7. the fix
  const FX: Opt[] = [
    { id: 'f-authz', text: 'Check invoice ownership on every request', why: 'Correct: the server must confirm the signed-in account owns the requested invoice before returning it.' },
    { id: 'f-guid', text: 'Replace numeric invoice IDs with random GUIDs', why: 'Unguessable IDs slow enumeration but leaked IDs still work: obscurity, not a fix.' },
    { id: 'f-rate', text: 'Rate-limit the invoice API to ten requests a minute', why: 'Rate limiting slows the attacker but still serves other customers’ data.' },
    { id: 'f-waf', text: 'Add a WAF rule that blocks sequential numeric IDs', why: 'Attackers can skip or shuffle IDs; the missing check remains.' },
    { id: 'f-mfa', text: 'Require multi-factor authentication at sign-in', why: 'The client signed in legitimately; the missing check is after sign-in.' },
    { id: 'f-log', text: 'Log every invoice request for a weekly review', why: 'Logging helps detection, but the data is still served.' },
  ];
  tasks.push(single({ ...tag, id: 'fix', exhibitRefs: [RI], concept: 'idor', prompt: 'What fixes the root cause?',
    options: pickOpts(FX[0], FX.slice(1), ['f-guid']), correct: 'f-authz',
    reason: 'IDOR exists because authorization is missing on object access. Random IDs, rate limits and WAF rules can reduce exploitation, but only a server-side ownership check removes the flaw.',
    takeaway: 'Authorize every object access on the server.',
    hints: ['Which option would stop a single request for someone else’s invoice?', 'Obscurity is not access control.'],
    evidence: [ev(RI, rL('GET /api/invoices/<id>'))], plausible: ['f-guid'] }, o));

  // 8. detection
  const D: Opt[] = [
    { id: 'd-distinct', text: 'Alert when one account fetches invoices it does not own', why: 'Correct: comparing each invoice with the caller’s account separates abuse from business accounts and own-list paging.' },
    { id: 'd-404', text: 'Alert on any single 404 response that the invoice API returns', why: 'Single 404s are common and say little; most of this attack returned 200.' },
    { id: 'd-login', text: 'Alert on every successful sign-in to the customer billing portal', why: 'That alerts on all customers and misses what happens after login.' },
    { id: 'd-size', text: 'Alert when any API response is larger than ten megabytes', why: 'Each invoice is small; size thresholds would not fire.' },
    { id: 'd-seq', text: 'Alert on any run of sequential invoice IDs from one client', why: 'Business accounts and paging do that legitimately; it would fire on them too.' },
    { id: 'd-ua', text: 'Alert on browsers that send an unusual user agent string', why: 'The client used an ordinary browser user agent.' },
  ];
  tasks.push(single({ ...tag, id: 'detect', exhibitRefs: ['A', 'B'], concept: 'idor', prompt: 'Which detection would catch this abuse without firing on the expected traffic?',
    options: pickOpts(D[0], D.slice(1), ['d-seq']), correct: 'd-distinct',
    reason: 'Ownership per request separates abuse from use: business accounts and paging fetch many invoices, but only their own, while enumeration returns other accounts’ invoices.',
    takeaway: 'Detect enumeration by objects the caller does not own.',
    hints: ['What does a business account’s traffic look like?', 'Which option compares the invoice with the caller?'],
    evidence: [ev('A', [L(exposedQ[0])]), ev('B', bL((b) => b.tag === 'att'))], plausible: ['d-seq'] }, o));

  const order = level === 1 ? ['verdict', 'owner', 'count', 'benign', 'flaw', 'fix', 'detect']
    : level === 2 ? ['verdict', 'owner', 'benign', 'count', 'flaw', 'fix', 'detect']
      : gapK ? ['verdict', 'gap', 'owner', 'benign', 'flaw', 'detect'] : ['verdict', 'owner', 'benign', 'flaw', 'detect', 'fix'];
  const ordered = order.flatMap((id) => tasks.filter((x) => x.id === id));
  const ph = r.phrase;
  return {
    templateId: 'web-idor', title: ph.pick(['Invoice API enumeration', 'Customers seeing each other’s data?', 'Sequential requests to the billing API', 'Broken access control in the logs']),
    intro: ph.pick([`A sequential-request rule fired on the billing API, most recently on ${X}.`, `A customer reported seeing an invoice that was not theirs, and the API rule flagged ${X}.`, `The privacy team asked whether any invoices were exposed; the latest alert names ${X}.`]),
    context: ph.pick([`${fa.org} runs its billing portal on two web nodes behind a load balancer.`, `${fa.org} must report every exposed customer invoice to the privacy team.`, `${fa.org} publishes a blog that an approved crawler indexes.`]),
    variant: kind, artifacts: [A, B, R], tasks: ordered,
    walkthrough: [
      { text: `${X}: ${benign ? `its business account owns invoices ${xIds}, so close` : gapK ? `no sign-in row, so check the API audit log for its account` : `its account owns none of invoices ${xIds}, so escalate`}.`, evidenceRefs: [ev('A', [L(xFirst)])] },
      { text: `${fa.att} signs in, fetches invoice ${fa.start}, then walks the following IDs: ${exposed} other invoices came back with 200; ${plural(misses, 'ID')} returned 404.`, evidenceRefs: [ev('A', walk.map(L))] },
      { text: 'The other sequential traffic (business bills, crawler pages, health checks, own-list paging) is explained by Exhibit ' + RI + '.' },
      { text: 'Candidates lose points by treating every sequential run as abuse, by counting the client’s own invoice, or by choosing random IDs as the fix.' },
    ],
    meta: { falsePositives: fa.decoys.length + 1, mixedFormat: fa.offset !== 0, outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined,
      verdict: benign ? `${X}’s business account owns every invoice it fetched: the rule fired on expected traffic.` : undefined },
    fingerprint: ['web-idor', kind, fa.att, X, String(fa.start), fa.site],
  };
}

const LINE = /^(\S+) - - \[([^\]]+)\] "(\S+) (\S+) HTTP\/1\.1" (\d+) (\d+) "[^"]*" "([^"]*)"$/;

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const A = seg.artifacts.find((x) => x.id === 'A')!;
  const B = seg.artifacts.find((x) => x.id === 'B')!;
  const C = seg.artifacts.find((x) => x.id === 'C')!;
  const reqs = A.lines.map((l, i) => { const m = LINE.exec(l)!; return { line: i + 1, ip: m[1], t: parseClf(m[2])!, method: m[3], path: m[4], status: Number(m[5]), ua: m[7] }; });
  const reg = C.lines.slice(2).map(cells).filter((c) => c.length >= 2);
  const regHas = (re: RegExp) => reg.some((c) => re.test(`${c[0]} ${c[1]}`));
  const ownOnly = regHas(/may only see invoices it owns/);
  const partial = regHas(/^Sign-in data .* only$/);
  const bizOk = regHas(/^Business accounts .*in a row/);
  const brow = B.lines.slice(2).map(cells).map((c) => ({ acc: c[0], type: c[1], from: c[2], owns: c[4] }));
  const ownsSet = (s: string) => { const out = new Set<number>(); for (const part of s.split(/,\s*/)) { const m = /^(\d+)-(\d+)$/.exec(part); if (m) for (let i = +m[1]; i <= +m[2]; i++) out.add(i); else if (/^\d+$/.test(part)) out.add(+part); } return out; };
  const accOf = (ip: string) => brow.find((b) => b.from === ip);
  const invId = (p: string) => { const m = /^\/api\/invoices\/(\d+)$/.exec(p); return m ? Number(m[1]) : null; };
  const fetched = (ip: string) => reqs.filter((q) => q.ip === ip && q.status === 200 && invId(q.path) !== null).map((q) => invId(q.path)!);
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const vt = t('verdict');
  if (vt) {
    const X = /fired on (\S+), first/.exec(vt.prompt)![1];
    const a = accOf(X);
    const ids = fetched(X);
    let v: string | null = null;
    if (!ownOnly) problems.push('verdict: no access rule in the register');
    else if (!a) v = partial ? VERDICT.unknown : null;
    else { const own = ownsSet(a.owns); v = ids.every((i) => own.has(i)) ? (a.type === 'Business' && bizOk ? VERDICT.close : null) : VERDICT.escalate; }
    if (!v) problems.push('verdict: no rule decides it'); else keys.verdict = { ids: vt.options.filter((op) => op.text === v).map((op) => op.id) };
  }
  const gt = t('gap'); if (gt) { if (regHas(/^API audit log/)) keys.gap = { ids: gt.options.filter((op) => /^Check the API audit log/.test(op.text)).map((op) => op.id) }; else problems.push('gap: no audit log in the register'); }
  const ow = t('owner');
  if (ow) {
    const line = Number(/on line (\d+) of Exhibit A/.exec(ow.prompt)![1]);
    const id = invId(reqs[line - 1].path)!;
    keys.owner = { ids: ow.options.filter((op) => { const b = brow.find((x) => x.acc === op.text); return !!b && ownsSet(b.owns).has(id); }).map((op) => op.id) };
  }
  const ct = t('count');
  if (ct) {
    const ip = /did (\S+) receive/.exec(ct.prompt)![1];
    const a = accOf(ip);
    if (!a) problems.push('count: no account for the client'); else { const own = ownsSet(a.owns); keys.count = { text: String(fetched(ip).filter((i) => !own.has(i)).length) }; }
  }
  const be = t('benign');
  if (be) keys.benign = { ids: be.options.filter((op) => {
    const ip = op.text.split(' ')[0]; const mine = reqs.filter((q) => q.ip === ip);
    if (/\/blog\/page/.test(op.text)) return regHas(/^ExampleBot .*crawler/) && mine.some((q) => q.path.startsWith('/blog/page/') && /ExampleBot/.test(q.ua));
    if (/\/health/.test(op.text)) return regHas(new RegExp(`^${ip.replace(/\./g, '\\.')} .*health`)) && mine.some((q) => q.path === '/health');
    if (/\?page=/.test(op.text)) return regHas(/own invoices, paged/) && mine.some((q) => /\?page=2/.test(q.path));
    const a = accOf(ip); const ids = fetched(ip);
    return !!a && ids.length > 1 && ids.every((i) => ownsSet(a.owns).has(i)) && a.type === 'Business' && bizOk;
  }).map((op) => op.id) };
  const pick = (id: string, re: RegExp) => { const x = t(id); if (x) keys[id] = { ids: x.options.filter((op) => re.test(op.text)).map((op) => op.id) }; };
  // Object returned by ID without an ownership check = IDOR; the fix is a server-side ownership check; the detection
  // compares each object with the caller's account.
  if (t('flaw') && !ownOnly) problems.push('flaw: no access rule in the register'); else pick('flaw', /^Insecure direct object reference$/);
  if (t('fix') && !ownOnly) problems.push('fix: no access rule in the register'); else pick('fix', /^Check invoice ownership on every request$/);
  pick('detect', /^Alert when one account fetches invoices it does not own$/);
  return { keys, problems };
}

export const idor: PbqTemplate<Facts> = {
  id: 'web-idor', version: 7, topic: 'webapp', domain: 'Vulnerability Management', name: 'IDOR enumeration in access logs',
  concepts: ['idor', 'false-positive-triage', 'collection-gap', 'time-normalization'],
  variants: ['plain', 'benign', 'gap'], provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
