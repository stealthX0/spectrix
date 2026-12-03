/**
 * SIEM 3: DNS tunneling in resolver logs. Many unique, long, high-entropy labels under one undocumented domain (TXT,
 * NULL or CNAME answers) versus look-alike benign patterns: reputation lookups that encode hashes in names, telemetry
 * with hashed subdomains and browser start-up probes of random single labels.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { BENIGN_DOMAINS, EXT_DOMAINS, PRIVATE_NETS, distinct } from '../../engines/pools';
import { drawBaseTime, iso, parseIso, SEC } from '../../engines/time';
import { bestContainment, classifyAction, type ActionId } from '../../rules/ir';
import type { Rng, Streams } from '../../rng';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView } from '../../types';
import { ev, multi, single, terminalTask } from '../helpers';

type Decoy = 'rep' | 'tele' | 'probe';
type RType = 'TXT' | 'NULL' | 'CNAME';
/** Documented services that also put long, hashed labels in DNS (drawn per PBQ so the options are not fixed). */
const REP_POOL = ['rep.avscan.example', 'filerep.secvendor.test', 'lookup.edr-cloud.example.net', 'hashcheck.av-intel.invalid'];
const TELE_POOL = ['telemetry.example.net', 'diag.os-vendor.test', 'metrics.device-mgmt.example.com', 'events.mdm-cloud.example'];
interface Facts { hosts: { name: string; ip: string }[]; tun: number; domain: string; rep: string; tele: string; web: string; rtype: RType; enc: 'hex' | 'b32'; decoys: Decoy[]; base: number; offset: number; level: Level; org: string }


function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const net = f.pick(PRIVATE_NETS);
  const nums = distinct(5, () => f.int(20, 240));
  const depts = f.sample(['FIN', 'HR', 'OPS', 'ENG', 'SAL', 'LEG', 'MKT'], 5);
  return {
    hosts: nums.map((x, i) => ({ name: `WS-${depts[i]}-${String(x).padStart(3, '0')}`, ip: `${net}.${x}` })),
    tun: f.int(0, 4), domain: core?.c2Domain ?? f.pick(EXT_DOMAINS), rep: f.pick(REP_POOL), tele: f.pick(TELE_POOL), web: f.pick(BENIGN_DOMAINS), rtype: f.pick<RType>(['TXT', 'NULL', 'CNAME']), enc: f.pick(['hex', 'b32'] as const),
    decoys: f.sample<Decoy>(['rep', 'tele', 'probe'], Math.max(1, f.int(k.falsePositives[0], k.falsePositives[1]))),
    base: core?.baseTime ?? drawBaseTime(f), offset: level === 3 ? f.pick([60, 120, -300, 330]) : 0, level,
    org: core?.org ?? f.pick(['Brightwater Credit Union', 'Pinecrest University', 'Calder Freight', 'Northwind Health']),
  };
}

/** Control wording; the solver reads which layer each one acts on (only a resolver-level block of the domain stops DNS). */
const CONTROL_TEXT = {
  // The domain is not named: naming it would answer the domain task.
  sink: 'Sinkhole the tunnel domain; only resolvers may send DNS out',
  https: 'Block outbound TCP 443 for all workstations at the perimeter firewall',
  mail: 'Add the tunnel domain to the email gateway block list',
  ttl: 'Raise the resolver cache TTL to one day for every record',
};
const B32 = 'abcdefghijklmnopqrstuvwxyz234567';
function label(n: Rng, len: number, enc: 'hex' | 'b32'): string {
  let s = '';
  for (let i = 0; i < len; i++) s += enc === 'hex' ? n.int(0, 15).toString(16) : B32[n.int(0, 31)];
  // Labels start with a letter (hostname rules), drawn from the label's own alphabet.
  return /^\d/.test(s) ? `${(enc === 'hex' ? 'abcdef' : 'abcdefghijklmnopqrstuvwxyz')[n.int(0, enc === 'hex' ? 5 : 25)]}${s.slice(1)}` : s;
}

interface Q { t: number; seq: number; res: 'hq' | 'branch'; ip: string; q: string; type: string; rcode: string; kind: string }

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const k = DIFFICULTY[level];
  const Qs: Q[] = [];
  let seq = 0;
  const th = fa.hosts[fa.tun];
  const others = fa.hosts.filter((_, i) => i !== fa.tun);
  const dh: Record<Decoy, { name: string; ip: string }> = { rep: others[0], tele: others[1], probe: others[2] };
  const nTun = level === 3 ? 10 : level === 2 ? 8 : 6;
  let t = fa.base;
  for (let i = 0; i < nTun; i++) {
    Qs.push({ t, seq: seq++, res: 'hq', ip: th.ip, q: `${label(n, n.int(36, 52), fa.enc)}.${fa.domain}`, type: fa.rtype, rcode: 'NOERROR', kind: 'tun' });
    t += n.int(2, 9) * SEC;
  }
  const span = Math.max(60, Math.floor((t - fa.base) / SEC));
  const at = () => fa.base + n.int(0, span) * SEC;
  if (fa.decoys.includes('rep')) for (let i = 0; i < 4; i++) Qs.push({ t: at(), seq: seq++, res: 'branch', ip: dh.rep.ip, q: `${label(n, 32, 'hex')}.${fa.rep}`, type: 'A', rcode: 'NOERROR', kind: 'rep' });
  if (fa.decoys.includes('tele')) for (let i = 0; i < 3; i++) Qs.push({ t: at(), seq: seq++, res: 'branch', ip: dh.tele.ip, q: `${label(n, n.int(20, 26), 'hex')}.${fa.tele}`, type: 'A', rcode: 'NOERROR', kind: 'tele' });
  if (fa.decoys.includes('probe')) { const t0 = at(); for (let i = 0; i < 3; i++) Qs.push({ t: t0 + i * SEC, seq: seq++, res: 'hq', ip: dh.probe.ip, q: label(n, n.int(7, 15), 'b32').replace(/\d/g, 'q'), type: 'A', rcode: 'NXDOMAIN', kind: 'probe' }); }
  const room = (level === 3 ? 36 : 30) - Qs.length;
  const nNoise = Math.max(2, Math.min(room, n.int(k.noise[0], k.noise[1])));
  // The first ordinary lookup is the web name offered as a distractor, so every option value is in the log.
  for (let i = 0; i < nNoise; i++) Qs.push({ t: at(), seq: seq++, res: n.pick(['hq', 'branch'] as const), ip: n.pick(fa.hosts).ip, q: i === 0 ? fa.web : n.pick(BENIGN_DOMAINS), type: n.pick(['A', 'A', 'AAAA']), rcode: 'NOERROR', kind: 'noise' });
  Qs.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const stamp = (q: Q) => (fa.offset && q.res === 'branch' ? iso(q.t, fa.offset) : iso(q.t));
  const A = { id: 'A', kind: 'table' as const, title: fa.offset ? 'Resolver query log (dns-hq logs UTC; dns-branch logs local time, offset shown)' : 'Resolver query log (times UTC)', source: 'DNS resolver export',
    lines: table(['time', 'resolver', 'client', 'query', 'type', 'rcode'], Qs.map((q) => [stamp(q), `dns-${q.res}`, q.ip, q.q, q.type, q.rcode])) };
  const B = { id: 'B', kind: 'table' as const, title: 'Hosts and documented DNS activity', source: 'Asset and service notes', lines: table(['Item', 'Note'], [
    ...fa.hosts.map((h) => [h.ip, `${h.name} (staff workstation)`]),
    [fa.rep, 'Endpoint protection file-reputation service: file hashes are sent as DNS labels'],
    [fa.tele, 'Approved OS telemetry: hashed device IDs in subdomains'],
    ['Single-label names', 'Browser start-up check: a few random names expected to fail (NXDOMAIN)'],
  ]) };
  const rowsOf = (pred: (q: Q) => boolean) => Qs.flatMap((q, i) => (pred(q) ? [i + 3] : []));
  const tl = rowsOf((q) => q.kind === 'tun');
  const tag = { topic: 'siem' as const };
  const tasks = [];
  const why = (h: { name: string; ip: string }) => {
    const d = (Object.keys(dh) as Decoy[]).find((x) => dh[x] === h && fa.decoys.includes(x));
    if (d === 'rep') return `${h.ip} sends long hashed names, but only to the documented reputation service ${fa.rep}.`;
    if (d === 'tele') return `${h.ip}’s hashed subdomains go to the approved telemetry domain.`;
    if (d === 'probe') return `${h.ip}’s random names are the browser start-up check: three quick NXDOMAIN lookups.`;
    if (!Qs.some((q) => q.ip === h.ip)) return `${h.ip} has no queries at all in Exhibit A.`;
    return `${h.ip} makes no lookups with long encoded labels; its queries are ordinary short web names.`;
  };
  tasks.push(single({ ...tag, id: 'host', exhibitRefs: ['A', 'B'], concept: 'dns-tunneling', prompt: 'Which host is most likely tunneling data over DNS?',
    options: fa.hosts.map((h, i) => ({ id: `h-${h.ip}`, text: `${h.name} (${h.ip})`, why: i === fa.tun ? `Correct: ${h.ip} sends a stream of long, unique, random-looking names under ${fa.domain}, an undocumented domain.` : why(h) })),
    correct: `h-${th.ip}`,
    reason: `Every query from ${th.ip} to ${fa.domain} carries a different 36 to 52 character label and asks for ${fa.rtype} records. Encoded data in labels, many unique names and an undocumented domain are the tunneling pattern.`,
    takeaway: 'Long, unique, random labels under one undocumented domain point to DNS tunneling.',
    hints: ['Group the queries by the domain at the end of each name.', 'Which long-label domain is not in Exhibit B?'],
    evidence: [ev('A', tl), ev('B', [fa.tun + 3])], plausible: [`h-${dh[fa.decoys[0]].ip}`] }, o));

  tasks.push(single({ ...tag, id: 'domain', exhibitRefs: ['A', 'B'], concept: 'dns-tunneling', prompt: 'Which domain should be sinkholed on the internal resolver?',
    options: [
      { id: 'd-tun', text: fa.domain, why: 'Correct: the undocumented domain receiving the encoded labels.' },
      { id: 'd-rep', text: fa.rep, why: 'This is the documented reputation service; its long labels are file hashes, and blocking it breaks endpoint protection.' },
      { id: 'd-tele', text: fa.tele, why: 'This approved telemetry domain is listed in Exhibit B.' },
      { id: 'd-web', text: fa.web, why: 'This is an ordinary web name with short labels; nothing is encoded in it.' },
    ], correct: 'd-tun',
    reason: `${fa.domain} is the only domain with many unique encoded labels that Exhibit B does not explain. Sinkholing it on the resolver cuts the channel for every host at once.`,
    takeaway: 'Sinkhole the tunnel domain, not documented services with long names.',
    hints: ['Long names alone are not enough: check Exhibit B.', 'Which long-label domain has no documented purpose?'],
    evidence: [ev('A', tl)], plausible: ['d-rep'] }, o));

  tasks.push(terminalTask({ ...tag, id: 'count', exhibitRefs: ['A'], concept: 'dns-tunneling', prompt: 'Use the terminal: how many queries did the tunneling host send under the tunneling domain?', answer: String(nTun), answerHint: 'a number',
    why: `Every one of the ${nTun} lookups from ${th.ip} under ${fa.domain} carries a new chunk of encoded data; the count helps size what may have left.`,
    reason: `Filtering Exhibit A for the client and the domain gives ${nTun} queries, each with a unique label: the volume of the channel in this window.`,
    takeaway: 'Quantify a channel before you report it.',
    hints: ["First find the host and the domain, then: grep '<host IP>' exhibit_a.txt | grep '<domain>' | wc -l", 'Each matching line is one query.'],
    evidence: [ev('A', tl)], plausible: [String(nTun + 1)] }));

  const tooLong = fa.rtype === 'CNAME' ? 'CNAME' : fa.rtype;
  tasks.push(multi({ ...tag, id: 'signals', exhibitRefs: ['A'], concept: 'dns-tunneling', prompt: 'Which characteristics of the suspect queries indicate tunneling? Select 3.',
    options: [
      { id: 's-len', text: 'Labels of 36+ random-looking characters', why: 'Correct: data is encoded into the labels, so they are long and high-entropy.' },
      { id: 's-uniq', text: 'Every query name is different', why: 'Correct: each query carries a new chunk of data, so names do not repeat and the resolver cannot answer from its cache.' },
      { id: 's-type', text: `${tooLong} record type requested`, why: `Correct: ${tooLong} answers can carry more data back than an A record, which is why many tunneling tools use them.` },
      { id: 's-port', text: 'The queries use UDP port 53', why: 'Ordinary DNS lookups use port 53 too, so the port does not separate tunneling from normal lookups.' },
      { id: 's-rcode', text: 'The responses return NOERROR', why: 'Most normal lookups succeed with NOERROR too.' },
      { id: 's-res', text: 'They go through the internal resolver', why: 'Every client in Exhibit A uses the internal resolvers.' },
    ], correct: ['s-len', 's-uniq', 's-type'],
    reason: 'Tunneling tools split data into encoded chunks, so names are long, random and do not repeat, and they often ask for record types that can carry data back (TXT, NULL, CNAME). Port, rcode and the resolver used are the same for normal traffic.',
    takeaway: 'Label length, uniqueness and record type are the DNS tunneling tells.',
    hints: ['Which properties differ from the ordinary web lookups?', 'Port 53 is used by every DNS lookup, normal or not.'],
    evidence: [ev('A', tl)], plausible: ['s-rcode'] }, o));

  // Regex task: the key is whichever option's real match set over the query column is exactly the tunnel queries.
  const esc = (s: string) => s.replace(/\./g, '\\.');
  const queries = Qs.map((q) => q.q);
  const tunSet = Qs.map((q) => q.kind === 'tun');
  const sameAsTun = (re: string) => { const x = new RegExp(re); return queries.every((q, i) => x.test(q) === tunSet[i]); };
  const tld = fa.domain.split('.').pop()!;
  // The key's form varies (long, short, any-character label) so it is not always the longest option.
  const keys: { re: string; why: string }[] = [
    { re: `^[a-z0-9]{36,}\\.${esc(fa.domain)}$`, why: `Correct: a label of 36 or more letters and digits, an escaped dot, then exactly ${fa.domain} at the end of the name.` },
    { re: `\\.${esc(fa.domain)}$`, why: `Correct: every name that ends in .${fa.domain}. Nothing else in Exhibit A uses that domain, so the short pattern is exact here.` },
    { re: `^[^.]{36,}\\.${esc(fa.domain)}$`, why: `Correct: [^.]{36,} is a first label of 36 or more non-dot characters, followed by exactly ${fa.domain}.` },
  ].filter((k) => sameAsTun(k.re));
  const pool: { re: string; why: string }[] = [
    { re: '^[a-z0-9]{20,}\\.', why: 'Any name whose first label has 20+ characters: it also catches documented services that put hashes in labels.' },
    { re: '^[a-z0-9]{36,}$', why: 'With $ straight after the label it only matches single-label names, and every suspect query has a domain after the label.' },
    { re: `^${esc(fa.domain)}$`, why: `Only the bare name ${fa.domain} would match; every suspect query has a long label in front of it.` },
    { re: `\\.${tld}$`, why: `Every name ending in .${tld} matches, not just the suspect domain.` },
    { re: `^[a-z]{36,}\\.${esc(fa.domain)}$`, why: 'Letters only: the encoded labels also contain digits, so suspect queries are missed.' },
    { re: `^[a-f0-9]{36,}\\.${esc(fa.domain)}$`, why: 'Hex digits only (a-f, 0-9): labels with other letters are missed.' },
    { re: `^[a-z0-9]{36,}\\.${esc(fa.domain)}\\.$`, why: 'The log shows names without a trailing root dot, so the final \\.$ matches nothing.' },
    { re: `^[a-z0-9]{20,}\\.(${esc(fa.domain)}|${esc(fa.rep)})$`, why: `The alternation adds ${fa.rep}, the documented reputation service, whose hashed labels would then raise alerts.` },
    { re: '^[a-z0-9]{7,15}$', why: 'This matches short single-label names such as browser start-up checks, not the suspect queries.' },
  ];
  const key = keys.length ? o.pick(keys) : undefined;
  const reOpts = key ? o.sample(pool.filter((p) => !sameAsTun(p.re)), 3) : [];
  if (reOpts.length === 3) tasks.push(single({ ...tag, id: 'regex', exhibitRefs: ['A'], concept: 'regex-filtering', prompt: 'You are writing a SIEM rule on the query field of Exhibit A. Which regular expression matches every tunneling query and nothing else in the log?',
    options: [{ id: 're-ok', text: key!.re, why: key!.why }, ...reOpts.map((p, i) => ({ id: `re-${i}`, text: p.re, why: p.why }))], correct: 're-ok',
    reason: `Anchor the pattern ($ ties it to the end of the name), escape the dots (\\.) and name the domain; describe the label ([a-z0-9]{36,}) when you need it. Then test the pattern against every line: it must match all ${nTun} suspect queries and none of the others.`,
    takeaway: 'Anchor, escape the dots, and test a pattern against the benign lines too.',
    hints: ['^ and $ tie the pattern to the start and end of the whole name.', 'Try each pattern against a documented-service line as well as a suspect one.'],
    evidence: [ev('A', tl)], plausible: ['re-0'] }, o));

  const DECOY_TEXT: Record<Decoy, string> = { rep: `lookups under ${fa.rep}`, tele: `lookups under ${fa.tele}`, probe: 'random single-label lookups (NXDOMAIN)' };
  const decoyList: Decoy[] = ['rep', 'tele', 'probe'];
  const present = decoyList.filter((d) => fa.decoys.includes(d));
  const absent = decoyList.filter((d) => !fa.decoys.includes(d));
  const fpOpts = [
    ...present.map((d) => ({ id: `f-${d}`, text: `${dh[d].ip}: ${DECOY_TEXT[d]}`, why: `Correct: Exhibit B documents this pattern and Exhibit A shows it from ${dh[d].ip}.` })),
    { id: 'f-tun', text: `${th.ip}: lookups under ${fa.domain}`, why: `Nothing in Exhibit B explains ${fa.domain}; this is the tunnel.` },
    ...absent.slice(0, 3 - present.length).map((d) => ({ id: `f-${d}`, text: `${dh[d].ip}: ${DECOY_TEXT[d]}`, why: `Exhibit A shows no such lookups from ${dh[d].ip}, so there is nothing to explain.` })),
  ];
  tasks.push(multi({ ...tag, id: 'benign', exhibitRefs: ['A', 'B'], concept: 'false-positive-triage', prompt: `The tunneling rule also flagged other activity. Which items appear in Exhibit A and are expected? Select ${present.length}.`,
    options: fpOpts, correct: present.map((d) => `f-${d}`),
    reason: 'Reputation lookups and telemetry also put long hashes into names, and browsers probe random names at start-up. They are documented, so they are false positives for a tunneling rule.',
    takeaway: 'Check documented services before calling long DNS names a tunnel.',
    hints: ['Match each flagged pattern to an entry in Exhibit B.', 'Make sure the pattern really appears in Exhibit A.'],
    evidence: [ev('A', rowsOf((q) => present.includes(q.kind as Decoy)))], plausible: ['f-tun'] }, o));

  tasks.push(single({ ...tag, id: 'control', exhibitRefs: ['A'], concept: 'dns-tunneling', prompt: 'Which control would stop this channel for every host, not just this one?',
    options: [
      { id: 'c-sink', text: CONTROL_TEXT.sink, why: 'Correct: the domain stops resolving everywhere, and clients cannot bypass the resolvers.' },
      { id: 'c-443', text: CONTROL_TEXT.https, why: 'The channel is DNS, not HTTPS; this breaks the web and leaves the tunnel open.' },
      { id: 'c-mail', text: CONTROL_TEXT.mail, why: 'An email block list has no effect on DNS resolution.' },
      { id: 'c-ttl', text: CONTROL_TEXT.ttl, why: 'Caching does nothing when every name is unique, which is the case here.' },
    ], correct: 'c-sink',
    reason: 'Tunnels rely on the resolver forwarding unique names to the operator’s name server. Sinkholing the domain breaks that path, and egress rules stop clients from querying outside resolvers directly.',
    takeaway: 'Sinkhole on the resolver and force DNS through it.',
    hints: ['Which layer carries the data?', 'Could a host bypass the internal resolver?'],
    evidence: [ev('A', tl)], plausible: ['c-ttl'] }, o));

  const cand: ActionId[] = ['isolate', 'poweroff', 'reimage', 'monitor'];
  const v = bestContainment(cand, { activeThreat: true });
  // Role words, not the host name: naming it would answer the host task.
  const txt: Record<string, string> = { isolate: 'Isolate the tunneling host with the EDR agent', poweroff: 'Unplug the tunneling host and switch it off', reimage: 'Reimage the tunneling host from the gold image now', monitor: 'Keep watching the tunneling host for another day' };
  const cw: Record<string, string> = { isolate: 'Correct: stops the channel and keeps memory for analysis (IR-1, IR-3).', poweroff: 'Violates IR-3: the memory of the tunneling process is lost.', reimage: 'Violates IR-3: evidence is wiped before scope is known.', monitor: 'Violates IR-4: data is leaving now, so waiting is not acceptable.' };
  tasks.push(single({ ...tag, id: 'respond', exhibitRefs: ['A'], domain: 'Incident Response and Management', concept: 'containment-vs-eradication', prompt: 'What should happen first for the tunneling host?',
    options: cand.map((c) => ({ id: `r-${c}`, text: txt[c], why: cw[c] })), correct: `r-${v.best}`, rules: ['IR-1', 'IR-3', 'IR-4'],
    reason: 'Isolation stops the exfiltration immediately while the host stays powered on for memory capture; the domain block and a hunt for other clients follow.',
    takeaway: 'Isolate first, keep memory, then hunt.',
    hints: ['Which option keeps volatile evidence?', 'Is waiting acceptable while data leaves?'],
    evidence: [ev('A', tl)], plausible: ['r-reimage'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'siem-dns', title: ph.pick(['Suspected DNS tunneling', 'Unusual DNS query names', 'Resolver log anomaly', 'Threat hunt: data in DNS labels']),
    intro: ph.pick(['A new rule for long DNS labels fired several times this morning.', 'The DNS team noticed one client sending thousands of unique names.', 'A data loss review asked whether anything is leaving over DNS.', 'Intel reported a tool that hides data in DNS queries.']),
    context: ph.pick([`${fa.org} forces all clients to use two internal resolvers.`, `${fa.org} runs endpoint protection that looks up file reputation over DNS.`, `${fa.org} has an office with its own resolver in another time zone.`]),
    variant: `${fa.rtype.toLowerCase()}-${fa.enc}`, artifacts: [A, B], tasks,
    walkthrough: [
      { text: 'Group queries by the registered domain and look at label length and uniqueness.', evidenceRefs: [ev('A', tl)] },
      { text: `Explain the documented patterns first with Exhibit B (${fa.decoys.join(', ')}).` },
      { text: `${th.ip} sends unique encoded labels under ${fa.domain} asking for ${fa.rtype}: tunneling.`, evidenceRefs: [ev('A', tl)] },
      { text: 'Candidates lose points by blocking the reputation service or by choosing a perimeter 443 block.' },
    ],
    meta: { falsePositives: fa.decoys.length, mixedFormat: fa.offset !== 0 },
    fingerprint: ['siem-dns', th.name, fa.domain, fa.rtype],
  };
}

function solve(seg: SolverView): SolverResult {
  const [A, B] = seg.artifacts;
  const rows = A.lines.slice(2).map(cells).map((c) => ({ t: parseIso(c[0])!, ip: c[2], q: c[3], type: c[4], rcode: c[5] }));
  const docs = B.lines.slice(2).map(cells).map((c) => c[0]).filter((x) => /\./.test(x) && !/^\d/.test(x));
  const base = (q: string) => q.split('.').slice(-2).join('.');
  const groups = new Map<string, typeof rows>();
  for (const x of rows) if (x.q.includes('.') && !docs.some((d) => x.q.endsWith(`.${d}`))) groups.set(base(x.q), [...(groups.get(base(x.q)) ?? []), x]);
  const tun = [...groups.entries()].filter(([, xs]) => xs.length >= 5 && new Set(xs.map((x) => x.q)).size === xs.length && xs.every((x) => x.q.split('.')[0].length >= 30));
  if (tun.length !== 1) return { keys: {}, problems: [`expected one tunnel domain, found ${tun.length}`] };
  const [dom, xs] = tun[0];
  const problems: string[] = [];
  const ips = new Set(xs.map((x) => x.ip));
  if (ips.size !== 1) return { keys: {}, problems: ['tunnel from several clients'] };
  const ip = [...ips][0];
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const one = (id: string, pick: (text: string) => boolean) => {
    const task = t(id);
    if (!task) return;
    const hit = task.options.filter((op) => pick(op.text));
    if (hit.length === 1) keys[id] = { ids: [hit[0].id] }; else problems.push(`${id}: ${hit.length} options match`);
  };
  one('host', (x) => x.endsWith(`(${ip})`));
  // The tunnel's registered domain may be longer than two labels: match the option that the tunnel names end in.
  one('domain', (x) => xs.every((r) => r.q.endsWith(`.${x}`)) && !docs.includes(x));
  if (t('count')) keys.count = { text: String(xs.length) };
  const s = t('signals'); if (s) keys.signals = { ids: s.options.filter((op) => /random-looking|is different|record type/.test(op.text)).map((op) => op.id) };
  const be = t('benign');
  if (be) keys.benign = { ids: be.options.filter((op) => {
    const [who, what] = op.text.split(': ');
    const mine = rows.filter((x) => x.ip === who);
    if (/single-label/.test(what)) return mine.some((x) => !x.q.includes('.') && x.rcode === 'NXDOMAIN');
    const m = /under (\S+)$/.exec(what);
    return !!m && docs.includes(m[1]) && mine.some((x) => x.q.endsWith(`.${m[1]}`));
  }).map((op) => op.id) };
  const rx = t('regex');
  if (rx) { const hit = rx.options.filter((op) => { const re = new RegExp(op.text); return rows.every((x) => re.test(x.q) === xs.includes(x)); }); keys.regex = { ids: hit.map((op) => op.id) }; if (hit.length !== 1) problems.push(`regex: ${hit.length} options match exactly the tunnel`); }
  // A control stops the channel for every host only if it acts on DNS resolution of the tunnel domain itself.
  one('control', (x) => /^sinkhole the tunnel domain\b/i.test(x));
  const rt = t('respond');
  if (rt) {
    const acts = rt.options.map((op) => ({ id: op.id, a: classifyAction(op.text) }));
    if (acts.some((x) => !x.a)) problems.push('respond: an option does not read as a known action');
    const v = bestContainment(acts.flatMap((x) => (x.a ? [x.a as ActionId] : [])), { activeThreat: true });
    const hit = acts.filter((x) => x.a === v.best);
    if (v.best && hit.length === 1) keys.respond = { ids: [hit[0].id] }; else problems.push('respond: rules do not give exactly one answer');
  }
  return { keys, problems };
}

export const dnsTunnel: PbqTemplate<Facts> = {
  id: 'siem-dns', version: 7, topic: 'siem', domain: 'Security Operations', name: 'DNS tunneling in resolver logs',
  concepts: ['dns-tunneling', 'regex-filtering', 'false-positive-triage', 'containment-vs-eradication'],
  variants: ['txt-hex', 'txt-b32', 'null-hex', 'null-b32', 'cname-hex', 'cname-b32'], provides: [], accepts: [],
  drawFacts, build, solve,
};
