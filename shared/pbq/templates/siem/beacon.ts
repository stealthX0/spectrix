/**
 * SIEM 2: C2 beaconing in flow logs. Regular intervals with jitter and similar byte counts to an undocumented external
 * address, versus documented periodic traffic (monitoring, NTP, backup heartbeat) and irregular browsing.
 */
import { DIFFICULTY, LEGACY_LOG_CAP } from '../../difficulty';
import { cells } from '../../engines/log';
import { DOC_NETS, PRIVATE_NETS, distinct } from '../../engines/pools';
import { drawBaseTime, dt, iso, parseIso, SEC } from '../../engines/time';
import { bestContainment, classifyAction, type ActionId } from '../../rules/ir';
import { optionByText } from '../../solverView';
import type { Streams } from '../../rng';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView } from '../../types';
import { ev, multi, single } from '../helpers';

type Benign = 'monitor' | 'ntp' | 'backup';
/** Human-readable byte count for option text (the exhibit keeps raw bytes). */
const size = (b: number) => (b >= 1e6 ? `${(b / 1e6).toFixed(1)} MB` : `${(b / 1e3).toFixed(1)} KB`);
interface Facts { hosts: { name: string; ip: string }[]; beacon: number; c2: string; exfil: string; interval: number; benign: Benign[]; monIp: string; ntpIp: string; bkpIp: string; cdn: string[]; base: number; offset: number; level: Level; org: string }
const INTERVALS = [60, 120, 300, 600];
const IV_TEXT: Record<number, string> = { 60: 'About every 1 minute', 120: 'About every 2 minutes', 300: 'About every 5 minutes', 600: 'About every 10 minutes' };
const BENIGN_IV: Record<Benign, number> = { monitor: 60, ntp: 1024, backup: 300 };

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const net = core ? core.internalNet.replace(/\.0\/24$/, '') : f.pick(PRIVATE_NETS);
  // In a Mixed chain host 0 is the shared CoreFacts user: the other hosts must not reuse its last octet or name number.
  const taken = core ? [Number(core.users[0].ip.split('.').pop()), Number(/(\d+)$/.exec(core.users[0].host)?.[1] ?? -1)] : [];
  const nums = distinct(7, () => { let x = f.int(20, 240); while (taken.includes(x)) x = f.int(20, 240); return x; });
  const hosts = nums.slice(0, 4).map((x, i) => ({ name: i === 0 && core ? core.users[0].host : `WS-${f.pick(['FIN', 'HR', 'OPS', 'ENG'])}-${String(x).padStart(3, '0')}`, ip: i === 0 && core ? core.users[0].ip : `${net}.${x}` }));
  const [n1, n2a] = f.shuffle(DOC_NETS);
  const c2 = core?.actorIp ?? `${n1}.${f.int(2, 254)}`;
  const n2 = c2.startsWith(`${n2a}.`) ? DOC_NETS.find((x) => !c2.startsWith(`${x}.`))! : n2a;
  return {
    hosts, beacon: core ? 0 : f.int(0, 3), c2, exfil: `${DOC_NETS.find((x) => !c2.startsWith(`${x}.`) && x !== n2)!}.${f.int(2, 254)}`, interval: f.pick(INTERVALS),
    benign: f.sample<Benign>(['monitor', 'ntp', 'backup'], Math.max(1, f.int(k.falsePositives[0], k.falsePositives[1]))),
    monIp: `${net}.${nums[4]}`, ntpIp: `${n2}.${f.int(2, 120)}`, bkpIp: `${net}.${nums[5]}`, cdn: [`${n2}.${f.int(121, 180)}`, `${n2}.${f.int(181, 254)}`],
    base: core?.baseTime ?? drawBaseTime(f), offset: level === 3 ? f.pick([330, 60, -300]) : 0, level, org: core?.org ?? f.pick(['Arcadia Software', 'Calder Freight', 'Hollis Manufacturing']),
  };
}

interface Flow { t: number; seq: number; src: string; dst: string; port: number; proto: 'TCP' | 'UDP'; out: number; inn: number; sensor: 'edge' | 'branch'; kind: string }

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const F: Flow[] = [];
  let seq = 0;
  const bh = fa.hosts[fa.beacon];
  const k = DIFFICULTY[level];
  const window = Math.min(fa.interval * 7, 3600);
  const count = Math.min(Math.floor(window / fa.interval), level === 3 ? 9 : 7);
  let t = fa.base;
  for (let i = 0; i < Math.max(5, count); i++) { F.push({ t, seq: seq++, src: bh.ip, dst: fa.c2, port: 443, proto: 'TCP', out: n.int(1100, 1400), inn: n.int(380, 620), sensor: 'edge', kind: 'beacon' }); t += Math.round(fa.interval * (1 + (n.next() - 0.5) * 0.16)) * SEC; }
  const end = t;
  const periodic = (src: string, dst: string, port: number, proto: 'TCP' | 'UDP', iv: number, kind: string, sensor: Flow['sensor'], sz: [number, number]) => {
    for (let x = fa.base + n.int(5, Math.min(iv, 120)) * SEC, c = 0; c < (iv > 300 ? 3 : 5); x += iv * SEC, c++) F.push({ t: x, seq: seq++, src, dst, port, proto, out: n.int(sz[0], sz[1]), inn: n.int(sz[0], sz[1]), sensor, kind });
  };
  const other = fa.hosts.filter((_, i) => i !== fa.beacon);
  // Each host sits in one office, behind one firewall: the beacon host and NTP client at the edge, the monitored and
  // backed-up hosts at the branch (as their periodic flows below), the rest alternating.
  const officeOf = (ip: string): Flow['sensor'] => (ip === bh.ip ? 'edge' : other.findIndex((h) => h.ip === ip) % 2 === 0 ? 'branch' : 'edge');
  if (fa.benign.includes('monitor')) periodic(other[0].ip, fa.monIp, 8443, 'TCP', BENIGN_IV.monitor, 'monitor', 'branch', [900, 1300]);
  if (fa.benign.includes('ntp')) periodic(other[1].ip, fa.ntpIp, 123, 'UDP', BENIGN_IV.ntp, 'ntp', 'edge', [76, 76]);
  if (fa.benign.includes('backup')) periodic(other[2].ip, fa.bkpIp, 9102, 'TCP', BENIGN_IV.backup, 'backup', 'branch', [300, 500]);
  const nNoise = Math.max(0, Math.min(LEGACY_LOG_CAP[level] - 2 - F.length, n.int(k.noise[0], k.noise[1])));
  for (let i = 0; i < nNoise; i++) { const h = n.pick(fa.hosts); F.push({ t: fa.base + n.int(0, Math.max(60, Math.floor((end - fa.base) / 1000))) * SEC, seq: seq++, src: h.ip, dst: n.pick(fa.cdn), port: 443, proto: 'TCP', out: n.int(2000, 40000), inn: n.int(80000, 2500000), sensor: officeOf(h.ip), kind: 'browse' }); }
  // One large upload from the beacon host to another undocumented address: bytes_out dwarfs bytes_in (exfiltration),
  // the mirror image of the CDN downloads.
  F.push({ t: fa.base + n.int(Math.floor((end - fa.base) / 2000), Math.floor((end - fa.base) / 1000)) * SEC, seq: seq++, src: bh.ip, dst: fa.exfil, port: 443, proto: 'TCP', out: 0, inn: 0, sensor: 'edge', kind: 'exfil' });
  const exf = F[F.length - 1]; exf.out = n.int(38_000_000, 95_000_000); exf.inn = Math.round(exf.out / n.int(25, 40)); // the ACKs coming back
  F.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const stamp = (q: Flow) => (fa.offset ? (q.sensor === 'branch' ? iso(q.t, fa.offset) : iso(q.t)) : dt(q.t));
  const A = { id: 'A', kind: 'table' as const, title: fa.offset ? `Firewall session log (edge sensor in UTC; branch sensor in local time, offset shown)` : 'Firewall session log (times UTC)', source: 'Flow / session export',
    lines: table(['start', 'sensor', 'src', 'dst', 'dport', 'proto', 'bytes_out', 'bytes_in'], F.map((q) => [stamp(q), q.sensor === 'edge' ? 'fw-edge' : 'fw-branch', q.src, q.dst, String(q.port), q.proto, String(q.out), String(q.inn)])) };
  const B = { id: 'B', kind: 'table' as const, title: 'Hosts and documented destinations', source: 'Asset notes', lines: table(['Address', 'Description'], [
    ...fa.hosts.map((h) => [h.ip, `${h.name} (staff workstation)`]),
    [fa.monIp, 'Monitoring server: agents check in every 60 s'], [fa.ntpIp, 'Public NTP pool server (time.example.com)'], [fa.bkpIp, 'Backup server: agent heartbeat every 5 minutes'],
    [`${fa.cdn[0]}, ${fa.cdn[1]}`, 'Content delivery network used by many sites'],
  ]) };
  const al = (pred: (q: Flow) => boolean) => F.flatMap((q, i) => (pred(q) ? [i + 3] : []));
  const tag = { topic: 'siem' as const };
  const tasks = [];
  const bl = al((q) => q.kind === 'beacon');
  const ben = fa.benign;

  tasks.push(single({ ...tag, id: 'host', exhibitRefs: ['A', 'B'], concept: 'beaconing', prompt: 'Which host shows command-and-control beaconing?',
    options: fa.hosts.map((h, i) => ({ id: `h-${h.ip}`, text: `${h.name} (${h.ip})`, why: i === fa.beacon ? `Correct: ${h.ip} connects to ${fa.c2}:443 at a steady interval with nearly identical small byte counts.` : (ben.includes('monitor') && h === other[0]) ? `${h.ip}’s regular traffic goes to the documented monitoring server in Exhibit B.` : (ben.includes('ntp') && h === other[1]) ? `${h.ip}’s periodic UDP 123 traffic is NTP to a documented time server.` : (ben.includes('backup') && h === other[2]) ? `${h.ip}’s heartbeat goes to the documented backup server.` : F.some((q) => q.src === h.ip) ? `${h.ip} only shows irregular CDN downloads, which is browsing.` : `${h.ip} has no sessions at all in Exhibit A.` })),
    correct: `h-${bh.ip}`,
    reason: `${bh.ip} contacts ${fa.c2} on 443 again and again at nearly the same interval, with small, similar request and response sizes, and the destination is not documented. Regularity to an unknown external address is the beacon signature.`,
    takeaway: 'Beacons are regular, small and repetitive; browsing is bursty.',
    hints: ['Group rows by source and destination, then look at the spacing between starts.', 'Check each regular destination against Exhibit B.'],
    evidence: [ev('A', bl), ev('B', [fa.beacon + 3])], plausible: [`h-${other[0].ip}`] }, o));

  tasks.push(single({ ...tag, id: 'interval', exhibitRefs: ['A'], concept: 'beaconing', prompt: 'Roughly how often does the beaconing host call out to its command-and-control destination?',
    options: INTERVALS.map((iv) => ({ id: `i-${iv}`, text: IV_TEXT[iv], why: iv === fa.interval ? 'Correct: the start times are about this far apart, with a little jitter.' : iv === 60 && ben.includes('monitor') ? 'One minute is the monitoring agent’s documented check-in, not the beacon.' : `The gaps between the beacon’s connections are not close to ${IV_TEXT[iv].toLowerCase().replace('about every ', '')}.` })),
    correct: `i-${fa.interval}`,
    reason: `Subtracting consecutive start times for ${bh.ip} to ${fa.c2} gives gaps close to ${fa.interval} seconds. Many implants add jitter (here up to about 8%), so the interval is not exact.`,
    takeaway: 'Measure the gaps; jitter blurs but does not hide the interval.',
    hints: ['Subtract consecutive start times for the beacon rows.', fa.offset ? 'All beacon rows come from one sensor, so offsets do not matter here.' : 'Ignore small differences: jitter is expected.'],
    evidence: [ev('A', bl)], plausible: [fa.interval === 60 ? 'i-120' : 'i-60'] }, o));

  tasks.push(single({ ...tag, id: 'block', exhibitRefs: ['A', 'B'], concept: 'ioc-extraction', prompt: 'Which destination should be blocked at the perimeter?',
    options: [
      { id: 'b-c2', text: fa.c2, why: 'Correct: the undocumented external destination of the beacon.' },
      { id: 'b-ntp', text: fa.ntpIp, why: 'This is the documented public NTP server; blocking it breaks time sync.' },
      { id: 'b-cdn', text: fa.cdn[0], why: 'This CDN serves many legitimate sites; the traffic to it is irregular browsing.' },
      ben.includes('monitor') || !ben.includes('backup')
        ? { id: 'b-mon', text: fa.monIp, why: 'This internal monitoring server is documented; its traffic stays inside the network, so a perimeter block would do nothing.' }
        : { id: 'b-mon', text: fa.bkpIp, why: 'This internal backup server is documented; its traffic stays inside the network, so a perimeter block would do nothing.' },
    ], correct: 'b-c2',
    reason: `${fa.c2} receives the regular check-ins and is not documented anywhere in Exhibit B, so it is the C2 address to block and hunt for elsewhere.`,
    takeaway: 'Block the C2 destination, not shared or documented services.',
    hints: ['Which destination of the regular traffic is external and undocumented?', 'Check Exhibit B for every candidate.'],
    evidence: [ev('A', bl)] }, o));

  const benOpts = [
    ...(ben.includes('monitor') ? [{ id: 'f-mon', text: `${other[0].ip} to ${fa.monIp}:8443 every 60 s`, why: 'Correct: documented monitoring agent check-ins.' }] : []),
    ...(ben.includes('ntp') ? [{ id: 'f-ntp', text: `${other[1].ip} to ${fa.ntpIp}:123/UDP`, why: 'Correct: NTP to the documented time server.' }] : []),
    ...(ben.includes('backup') ? [{ id: 'f-bkp', text: `${other[2].ip} to ${fa.bkpIp}:9102 every 5 min`, why: 'Correct: the documented backup agent heartbeat.' }] : []),
    { id: 'f-c2', text: `${bh.ip} to ${fa.c2}:443 at a steady interval`, why: 'This is the beacon: regular traffic to an undocumented external address.' },
    { id: 'f-cdn', text: `Several hosts to ${fa.cdn[0]}:443 in bursts`, why: 'This traffic is irregular, not periodic: ordinary browsing rather than a documented periodic job.' },
  ];
  if (benOpts.length < 4) benOpts.push({ id: 'f-none', text: 'None of the periodic flows can be explained', why: 'Exhibit B documents at least one periodic flow, so this is not true.' });
  tasks.push(multi({ ...tag, id: 'benign', exhibitRefs: ['A', 'B'], concept: 'false-positive-triage', prompt: `Which periodic flows are documented, expected activity? Select ${ben.length}.`, options: benOpts, correct: benOpts.filter((x) => x.id.startsWith('f-') && !['f-c2', 'f-cdn', 'f-none'].includes(x.id)).map((x) => x.id),
    reason: 'Regularity alone is not malicious: monitoring agents, NTP and backup heartbeats are periodic by design. They are explained by Exhibit B; the beacon is not.',
    takeaway: 'Rule out documented periodic jobs before calling a beacon.',
    hints: ['List every destination that shows regular spacing.', 'Which of them does Exhibit B explain?'],
    evidence: [ev('A', al((q) => ben.includes(q.kind as Benign))), ev('B', [fa.hosts.length + 3, fa.hosts.length + 4, fa.hosts.length + 5])], plausible: ['f-c2'] }, o));

  tasks.push(single({ ...tag, id: 'signal', exhibitRefs: ['A'], concept: 'beaconing', prompt: 'Which characteristic in Exhibit A best separates the beacon from normal web browsing?',
    options: [
      { id: 's-reg', text: 'Small sessions at a steady interval', why: 'Correct: regular timing and consistent small sizes are the beacon fingerprint.' },
      { id: 's-big', text: 'Large downloads from a single destination', why: 'Large downloads here are CDN browsing; beacons move little data per check-in.' },
      { id: 's-port', text: 'Use of TCP port 443 to an external address', why: 'Port 443 is used by most legitimate traffic too; it does not distinguish anything.' },
      { id: 's-many', text: 'Connections to many different destinations', why: 'The beacon talks to one destination; many destinations suggests browsing.' },
    ], correct: 's-reg',
    reason: 'Browsing creates bursts of variable-size sessions to many destinations. The beacon creates evenly spaced, small, similar sessions to one address.',
    takeaway: 'Look at timing and size consistency, not the port.',
    hints: ['Compare bytes and spacing of the beacon rows with the CDN rows.', 'Which property does the CDN traffic lack?'],
    evidence: [ev('A', bl)], plausible: ['s-port'] }, o));

  const ex = F.find((q) => q.kind === 'exfil')!;
  const dl = [...F].filter((q) => q.kind === 'browse').sort((a, b) => b.inn - a.inn)[0];
  const bc = F.find((q) => q.kind === 'beacon')!;
  // Prefer a documented flow whose destination is also a choice in the block task, so naming the C2 here is not unique.
  const per = F.find((q) => q.kind === 'monitor') ?? F.find((q) => q.kind === 'ntp') ?? F.find((q) => q.kind === 'backup');
  const fl = (q: Flow) => `${q.src} → ${q.dst}:${q.port} (sent ${size(q.out)}, received ${size(q.inn)})`;
  const exOpts = [
    { id: 'x-exfil', text: fl(ex), why: `Correct: about ${Math.round(ex.out / 1e6)} MB left the network in one session to an undocumented address; what came back is little more than acknowledgements.` },
    ...(dl ? [{ id: 'x-dl', text: fl(dl), why: 'Most of the bytes came in (bytes_in): a download from the CDN, which is ordinary browsing.' }] : []),
    { id: 'x-beacon', text: fl(bc), why: 'A beacon check-in moves a few hundred bytes each way; it controls the implant but carries little data.' },
    ...(per ? [{ id: 'x-per', text: fl(per), why: 'A small periodic flow to a documented service in Exhibit B.' }] : []),
  ];
  if (exOpts.length >= 3) tasks.push(single({ ...tag, id: 'exfil', exhibitRefs: ['A', 'B'], concept: 'data-exfiltration', prompt: 'Which session in Exhibit A most likely carried data out of the network?',
    options: exOpts, correct: 'x-exfil',
    reason: `Direction matters: bytes_out is what the internal host sent. ${ex.src} uploaded about ${Math.round(ex.out / 1e6)} MB to ${ex.dst}, which Exhibit B does not document, while the large CDN sessions are downloads (bytes_in). A big outbound transfer from a host that is already beaconing points to exfiltration.`,
    takeaway: 'Compare bytes_out with bytes_in: big uploads to unknown destinations are exfiltration candidates.',
    hints: ['bytes_out counts what the internal host sent; bytes_in what it received.', 'Is the destination documented in Exhibit B?'],
    evidence: [ev('A', al((q) => q.kind === 'exfil'))], plausible: dl ? ['x-dl'] : undefined }, o));

  const cand: ActionId[] = ['isolate', 'poweroff', 'reimage', 'monitor'];
  const v = bestContainment(cand, { activeThreat: true });
  // Role words, not the host name: naming it would answer the host task.
  const txt: Record<string, string> = { isolate: 'Isolate the beaconing host with the EDR agent', poweroff: 'Unplug the beaconing host and power it off', reimage: 'Reimage the beaconing host before anything else', monitor: 'Watch the beaconing host for another day first' };
  const why: Record<string, string> = { isolate: 'Correct: stops the C2 channel and keeps memory for analysis (IR-1, IR-3).', poweroff: 'Violates IR-3: memory evidence of the implant is lost.', reimage: 'Violates IR-3: evidence is wiped and other infected hosts may be missed.', monitor: 'Violates IR-4: the implant is active and can receive commands at any check-in.' };
  tasks.push(single({ ...tag, id: 'respond', exhibitRefs: ['A'], domain: 'Incident Response and Management', concept: 'containment-vs-eradication', prompt: 'The implant on the beaconing host is still checking in. What should happen first?', options: cand.map((c) => ({ id: `r-${c}`, text: txt[c], why: why[c] })), correct: `r-${v.best}`, rules: ['IR-1', 'IR-3', 'IR-4'],
    reason: 'Isolation cuts the C2 channel while preserving memory for analysis; blocking the C2 address and hunting for other beaconing hosts follow.',
    takeaway: 'Isolate the beaconing host, then hunt for others.',
    hints: ['Which option keeps volatile evidence?', 'Is waiting acceptable with an active implant?'],
    evidence: [ev('A', bl)], plausible: ['r-reimage'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'siem-beacon', title: ph.pick(['Suspected C2 beaconing', 'Periodic outbound connections', 'Threat hunt: regular check-ins', 'Flow log anomaly review']),
    intro: ph.pick(['A threat hunt query for periodic outbound sessions returned several candidates.', 'The network team noticed steady small connections from a workstation.', 'A new detection rule for beaconing fired and needs triage.', 'Intel warned about a loader that checks in at fixed intervals.']),
    context: ph.pick([`${fa.org} runs monitoring and backup agents that check in on schedules.`, `${fa.org} documents every approved periodic destination in its asset notes.`, `${fa.org} has staff in two offices with separate firewalls.`]),
    variant: `iv-${fa.interval}`, artifacts: [A, B], tasks,
    walkthrough: [
      { text: 'Group sessions by source and destination and look at spacing and sizes.', evidenceRefs: [ev('A', bl)] },
      { text: `Explain the documented periodic flows first using Exhibit B (${ben.join(', ')}).` },
      { text: `${bh.ip} to ${fa.c2}: about ${fa.interval} s apart, small and similar: a beacon.`, evidenceRefs: [ev('A', bl)] },
      { text: 'Candidates lose points by flagging the monitoring check-ins or by blocking the CDN.' },
    ],
    meta: { falsePositives: ben.length, mixedFormat: fa.offset !== 0 },
    fingerprint: ['siem-beacon', bh.name, fa.c2, String(fa.interval)],
  };
}

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const [A, B] = seg.artifacts;
  const rows = A.lines.slice(2).map(cells).map((c) => ({ t: parseIso(c[0])!, src: c[2], dst: c[3], port: Number(c[4]) }));
  const documented = new Set(B.lines.slice(2).map(cells).flatMap((c) => c[0].split(', ')));
  const groups = new Map<string, number[]>();
  for (const x of rows) groups.set(`${x.src}>${x.dst}:${x.port}`, [...(groups.get(`${x.src}>${x.dst}:${x.port}`) ?? []), x.t]);
  const beacons = [...groups.entries()].filter(([k, ts]) => {
    if (ts.length < 5) return false;
    const dst = k.split('>')[1].split(':')[0];
    if (documented.has(dst)) return false;
    const gaps = ts.slice(1).map((x, i) => (x - ts[i]) / 1000);
    const mean = gaps.reduce((s, g) => s + g, 0) / gaps.length;
    return gaps.every((g) => Math.abs(g - mean) / mean < 0.15);
  });
  if (beacons.length !== 1) return { keys: {}, problems: [`expected one beacon, found ${beacons.length}`] };
  const [key, ts] = beacons[0];
  const src = key.split('>')[0]; const dst = key.split('>')[1].split(':')[0];
  const gaps = ts.slice(1).map((x, i) => (x - ts[i]) / 1000).sort((a, b) => a - b);
  const median = gaps[Math.floor(gaps.length / 2)];
  const iv = INTERVALS.reduce((best, x) => (Math.abs(x - median) < Math.abs(best - median) ? x : best), INTERVALS[0]);
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const one = (id: string, pick: (text: string) => boolean) => {
    const task = t(id);
    if (!task) return;
    const hit = task.options.filter((o) => pick(o.text));
    if (hit.length === 1) keys[id] = { ids: [hit[0].id] }; else problems.push(`${id}: ${hit.length} options match`);
  };
  one('host', (x) => x.endsWith(`(${src})`));
  const i = t('interval'); const iid = optionByText(i, IV_TEXT[iv]); if (i && iid) keys.interval = { ids: [iid] }; else if (i) problems.push('interval: no option');
  one('block', (x) => x === dst);
  const be = t('benign'); if (be) keys.benign = { ids: be.options.filter((o) => { const m = /^(\S+) to (\S+?):/.exec(o.text); return !!m && documented.has(m[2]) && rows.some((r) => r.src === m[1] && r.dst === m[2]) && (groups.get(`${m[1]}>${m[2]}:${rows.find((r) => r.src === m[1] && r.dst === m[2])!.port}`)?.length ?? 0) >= 2; }).map((o) => o.id) };
  // The beacon's measured properties: one destination, evenly spaced, small sessions; the option describing that wins.
  one('signal', (x) => /^small sessions at a steady interval$/i.test(x));
  const xt = t('exfil');
  if (xt) {
    const raw = A.lines.slice(2).map(cells).map((c) => ({ src: c[2], dst: c[3], out: Number(c[6]), inn: Number(c[7]) }));
    const up = raw.filter((x) => !documented.has(x.dst) && x.out > 10 * x.inn).sort((a, b) => b.out - a.out)[0];
    const op = up && xt.options.find((o) => o.text.includes(`${up.src} → ${up.dst}:`) && o.text.includes(`sent ${size(up.out)},`));
    if (op) keys.exfil = { ids: [op.id] }; else problems.push('exfil: no upload found');
  }
  const rt = t('respond');
  if (rt) {
    const acts = rt.options.map((o) => ({ id: o.id, a: classifyAction(o.text) }));
    if (acts.some((x) => !x.a)) problems.push('respond: an option does not read as a known action');
    const v = bestContainment(acts.flatMap((x) => (x.a ? [x.a as ActionId] : [])), { activeThreat: true });
    const hit = acts.filter((x) => x.a === v.best);
    if (v.best && hit.length === 1) keys.respond = { ids: [hit[0].id] }; else problems.push('respond: rules do not give exactly one answer');
  }
  return { keys, problems };
}

export const beacon: PbqTemplate<Facts> = {
  id: 'siem-beacon', version: 7, topic: 'siem', domain: 'Security Operations', name: 'C2 beaconing in flow logs',
  concepts: ['beaconing', 'data-exfiltration', 'ioc-extraction', 'false-positive-triage', 'containment-vs-eradication'],
  variants: ['iv-60', 'iv-120', 'iv-300', 'iv-600'], provides: ['compromised-host', 'attacker-ip'], accepts: ['compromised-host'],
  drawFacts, build, solve,
};
