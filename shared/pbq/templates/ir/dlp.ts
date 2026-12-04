/**
 * IR 4: data loss alerts (objective 1.1 sensitive data protection: DLP, PII, cardholder data; 1.2 data exfiltration;
 * 3.2 scope; review 3, phase 4). The endpoint DLP agent logs every transfer to removable media, web uploads and
 * external email with the sensitive data it matched; one transfer fires the rule. Three structures:
 *  - usb: a copy to a removable drive. Exhibit B is the EDR removable-device log (which device, encrypted or not).
 *  - upload: a browser upload. Exhibit B is the web proxy log (which domain).
 *  - mail: an external email. Exhibit B is the mail gateway log (which recipient).
 * Exhibit A is the DLP agent's transfer log, which names the channel but not the destination. The reference is the
 * data-handling register: registered devices or approved channels with the data class each may carry and an end
 * date, an ended approval and a retired entry. Kinds: plain (the register does not list the destination), ended (its
 * approval had ended), class (the destination is approved for the other data class), benign (BN-1/BN-3), and at L3
 * gap (Exhibit B paused during the transfer, so the destination is unknown: AN-1; another source fills it, AN-2).
 * PII and cardholder data are the objectives' terms; thresholds and approvals are the scenario's (no external facts).
 * Keys come from the facts; the solver re-derives every key from the exhibit text.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { EXT_DOMAINS, FIRST, LAST, distinct } from '../../engines/pools';
import { day, drawBaseTime, dt, iso, parseIso, MIN, SEC } from '../../engines/time';
import type { Rng, Streams } from '../../rng';
import { bestDisposition, classifyTriage, type TriageId } from '../../rules/triage';
import { choiceByLabel, optionByText } from '../../solverView';
import { table } from '../../text';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Family = 'usb' | 'upload' | 'mail';
type Kind = 'plain' | 'ended' | 'class' | 'benign' | 'gap';
type Cls = 'PII' | 'CHD';
interface Host { name: string; ip: string; user: string }
interface Entry { dest: string; data: string; until: number; retired?: boolean }

interface Facts {
  family: Family; kind: Kind; level: Level; org: string; base: number; span: number; offset: number;
  /** 0 the user whose transfer fires the rule, 1 a transfer just under the threshold, 2 a large copy to an internal share. */
  hosts: Host[];
  cls: Cls; count: number; nearCls: Cls; nearCount: number; shareCount: number;
  /** The destination of the flagged transfer; the destinations of other transfers on the same channel. */
  dest: string; others: string[];
  /** Register entries (days back from the transfer day; negative = after it). The flagged destination's entry is first when listed. */
  entries: Entry[];
  t0: number;
  refFirst: boolean;
}

const DAY = 24 * 60 * MIN;
const p2 = (n: number) => String(n).padStart(2, '0');
const ORGS = ['Calder Freight', 'Brightwater Credit Union', 'Hollis Manufacturing', 'Pinecrest University', 'Meridian Retail Group', 'Arcadia Software'];
const PII_MIN = 100; const CHD_MIN = 10;
const UNIT: Record<Cls, string> = { PII: 'records', CHD: 'card numbers' };
const CHANNEL: Record<Family, string> = { usb: 'removable drive', upload: 'web upload', mail: 'external email' };
const B_TITLE: Record<Family, string> = { usb: 'EDR removable-device events', upload: 'Web proxy log (uploads)', mail: 'Mail gateway log (outbound)' };
const B_SOURCE: Record<Family, string> = { usb: 'EDR console export', upload: 'Proxy log export', mail: 'Mail gateway export' };
const DEVICE_VENDORS = ['Corvane FlashKey', 'Halberd SecureStick', 'Nordane DataPod', 'Tessaly PocketDrive'];
const ENTRY_TYPE: Record<Family, string> = { usb: 'registered device', upload: 'approved channel', mail: 'approved channel' };

function drawKind(f: Rng, level: Level): Kind {
  if (level === 1) return f.pick<Kind>(['plain', 'ended', 'class']);
  if (level === 2) return f.weighted<Kind>([['benign', 0.1], ['plain', 0.3], ['ended', 0.3], ['class', 0.3]]);
  return f.weighted<Kind>([['benign', 0.16], ['gap', 0.26], ['plain', 0.2], ['ended', 0.19], ['class', 0.19]]);
}

function destPool(f: Rng, family: Family, n: number): string[] {
  if (family === 'usb') {
    const hex = () => Array.from({ length: 10 }, () => '0123456789ABCDEF'[f.int(0, 15)]).join('');
    return distinct(n, () => `${f.pick(DEVICE_VENDORS)} SN ${hex()}`);
  }
  const doms = f.shuffle(EXT_DOMAINS.filter((_, i) => i % 4 === 3)).slice(0, n);
  if (family === 'upload') return doms.map((d) => `files.${d}`);
  return doms.map((d) => `${f.pick(['transfers', 'intake', 'records', 'claims', 'data'])}@${d}`);
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const drawn = drawKind(f, level);
  const kind: Kind = core && drawn === 'benign' ? 'plain' : drawn;
  const family = f.pick<Family>(['usb', 'upload', 'mail']);
  const H = level === 1 ? 5 : level === 2 ? 6 : 7;
  const net = f.pick(['10.20.30', '10.40.12', '172.16.8', '192.168.50']);
  const names = distinct(H, () => `WS-${f.pick(['FIN', 'HR', 'OPS', 'PAY', 'SAL', 'LEG'])}-${String(f.int(1, 140)).padStart(3, '0')}`);
  const ips = distinct(H, () => `${net}.${f.int(10, 250)}`);
  const users = distinct(H, () => `${f.pick(FIRST)}.${f.pick(LAST)}`);
  const hosts: Host[] = names.map((name, i) => ({ name, ip: ips[i], user: users[i] }));
  const cls: Cls = f.pick(['PII', 'CHD']);
  const other: Cls = cls === 'PII' ? 'CHD' : 'PII';
  const count = cls === 'PII' ? f.int(140, 900) : f.int(14, 90);
  const nearCls: Cls = f.pick(['PII', 'CHD']);
  const nearCount = nearCls === 'PII' ? f.int(60, 95) : f.int(5, 9);
  const shareCount = f.int(1000, 2400);
  const pool = destPool(f, family, Math.max(6, H + 1));
  const dest = pool[0];
  const others = pool.slice(1);
  // Register: the flagged destination (unless plain), two current approvals, an ended one and a retired one.
  const both = 'PII, CHD';
  const entries: Entry[] = [];
  if (kind !== 'plain') entries.push({ dest, data: kind === 'class' ? other : f.chance(0.5) ? both : cls, until: kind === 'ended' ? f.int(2, 60) : -f.int(30, 400) });
  entries.push({ dest: others[0], data: f.pick([both, 'PII', 'CHD']), until: -f.int(30, 400) });
  entries.push({ dest: others[1], data: f.pick([both, 'PII']), until: -f.int(30, 400) });
  entries.push({ dest: others[2], data: f.pick([both, 'PII', 'CHD']), until: f.int(5, 90) });
  entries.push({ dest: others[3], data: f.pick([both, 'PII']), until: f.int(100, 400), retired: true });
  const span = level === 1 ? 60 : level === 2 ? 90 : 120;
  return {
    family, kind, level, org: f.pick(ORGS), base: drawBaseTime(f), span, offset: level === 3 ? f.pick([60, 120, -300, -240, 330]) : 0,
    hosts, cls, count, nearCls, nearCount, shareCount, dest, others, entries,
    t0: f.int(10, span - 15), refFirst: level >= 2 && f.chance(0.25),
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Exhibits                                                                                                           */
/* ------------------------------------------------------------------------------------------------------------------ */

interface ARow { t: number; seq: number; h: number; channel: string; data: string; items: string; tag: 'flag' | 'near' | 'share' | 'noise' }
interface BRow { t: number; seq: number; h: number | null; cols: string[]; tag: 'flag' | 'other' | 'noise' | 'pause' }
interface Built { A: Artifact; B: Artifact; R: Artifact; aRows: ARow[]; bRows: BRow[]; rLine: (p: (c: string[]) => boolean) => number[] }

function exhibits(fa: Facts, n: Rng): Built {
  const at = (m: number) => fa.base + m * MIN;
  const between = (a: number, b: number) => a + n.int(0, Math.max(0, Math.floor((b - a) / SEC))) * SEC;
  let seq = 0;
  const H = fa.hosts.length;
  const ch = CHANNEL[fa.family];
  const aRows: ARow[] = [];
  const aRow = (t: number, h: number, channel: string, data: string, items: string, tag: ARow['tag']) => aRows.push({ t, seq: seq++, h, channel, data, items, tag });
  const t0 = at(fa.t0) + n.int(0, 59) * SEC;
  aRow(t0, 0, ch, fa.cls, String(fa.count), 'flag');
  const tNear = between(at(2), at(fa.span - 2));
  aRow(tNear, 1, ch, fa.nearCls, String(fa.nearCount), 'near');
  aRow(between(at(2), at(fa.span - 2)), 2, 'internal share', 'PII', String(fa.shareCount), 'share');
  const goalA = fa.level === 1 ? n.int(16, 20) : fa.level === 2 ? n.int(33, 40) : n.int(57, 65);
  const chans = ['removable drive', 'web upload', 'external email', 'internal share'];
  // Ordinary transfers: no sensitive match, or a few records well under the thresholds. The flagged user's other
  // rows keep away from the flagged minute.
  const noise = (h: number) => {
    let t = between(at(0), at(fa.span));
    if (h === 0 && Math.abs(t - t0) < 4 * MIN) t = t0 + (n.chance(0.5) ? -1 : 1) * n.int(5, 12) * MIN;
    const c = n.chance(0.45) ? ch : n.pick(chans);
    const m = n.chance(0.6) ? '-' : n.pick<Cls>(['PII', 'CHD']);
    aRow(t, h, c, m, m === '-' ? '-' : String(m === 'PII' ? n.int(2, 30) : n.int(2, 4)), 'noise');
  };
  for (let h = 0; h < H; h++) for (let i = aRows.filter((x) => x.h === h).length; i < Math.floor(goalA / H); i++) noise(h);
  while (aRows.length < goalA) noise(n.int(0, H - 1));
  aRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const A: Artifact = { id: 'A', kind: 'table', title: 'Endpoint DLP agent: transfers inspected (times UTC)', source: 'DLP console export',
    lines: table(['time', 'host', 'user', 'channel', 'match', 'items'], aRows.map((x) => [dt(x.t), fa.hosts[x.h].name, fa.hosts[x.h].user, x.channel, x.data, x.items])) };

  // Exhibit B: one row per transfer on the family's channel, naming the destination; plus other activity.
  const detail = (big: boolean) => fa.family === 'usb' ? `file copy, ${big ? n.int(40, 400) : n.int(2, 12)} files`
    : fa.family === 'upload' ? `POST ${big ? n.int(2, 40) : n.int(1, 9) / 10 + 0.1} MB` : `attachment ${big ? n.int(2, 30) : n.int(1, 9) / 10 + 0.1} MB`;
  const goalB = fa.level === 1 ? n.int(11, 13) : fa.level === 2 ? n.int(22, 27) : n.int(36, 42);
  const B0: BRow[] = [];
  const bRow = (t: number, h: number, dest: string, det: string, tag: BRow['tag']) => B0.push({ t, seq: seq++, h, cols: [fa.hosts[h].name, fa.hosts[h].user, dest, det], tag });
  const sameCh = aRows.filter((x) => x.channel === ch);
  const destFor = new Map<ARow, string>();
  // The near-miss transfer goes to a current approved destination; ordinary ones to any destination in the pool.
  // A removable drive belongs to one host: host 0 uses the flagged device, host h the device others[h - 1].
  const own = (h: number) => (h === 0 ? fa.dest : fa.others[(h - 1) % fa.others.length]);
  for (const x of sameCh) destFor.set(x, x.tag === 'flag' ? fa.dest : x.tag === 'near' ? fa.others[0] : fa.family === 'usb' ? own(x.h) : n.pick(fa.others));
  for (const [x, d] of destFor) bRow(x.t + n.int(1, 3) * SEC, x.h, d, detail(x.tag === 'flag'), x.tag === 'flag' ? 'flag' : 'other');
  if (fa.family === 'usb') for (const [x, d] of destFor) if (B0.length < goalB) bRow(x.t - n.int(20, 120) * SEC, x.h, d, 'mounted', 'other');
  const extra = (h: number) => {
    let t = between(at(0), at(fa.span));
    if (h === 0 && Math.abs(t - t0) < 4 * MIN) t = t0 - n.int(6, 12) * MIN;
    const d = fa.family === 'usb' ? own(h) : n.pick(fa.others);
    bRow(t, h, d, fa.family === 'usb' ? 'removed' : fa.family === 'upload' ? `GET ${n.int(1, 9) / 10 + 0.1} MB` : 'reply received', 'noise');
  };
  while (B0.length < goalB) extra(n.int(0, H - 1));
  let bRows = B0;
  if (fa.kind === 'gap') {
    const ps = t0 - n.int(60, 200) * SEC; const pe = t0 + n.int(60, 200) * SEC;
    bRows = B0.filter((x) => x.t < ps || x.t > pe);
    while (bRows.length < goalB - 2) { const h = n.int(1, H - 1); const t = n.chance(0.5) ? between(at(0), Math.max(at(0), ps - MIN)) : between(pe + MIN, Math.max(pe + MIN, at(fa.span))); bRows.push({ t, seq: seq++, h, cols: [fa.hosts[h].name, fa.hosts[h].user, fa.family === 'usb' ? own(h) : n.pick(fa.others), fa.family === 'usb' ? 'removed' : fa.family === 'upload' ? 'GET 0.4 MB' : 'reply received'], tag: 'noise' }); }
    const mk = (t: number, text: string): BRow => ({ t, seq: seq++, h: null, cols: ['-', '-', '-', text], tag: 'pause' });
    bRows.push(mk(ps, '[collector] export paused'), mk(pe, '[collector] export resumed'));
  }
  bRows.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const off = fa.offset;
  const zone = off ? `local time, UTC${off > 0 ? '+' : '-'}${p2(Math.floor(Math.abs(off) / 60))}:${p2(Math.abs(off) % 60)}` : 'times UTC';
  const fmt = (t: number) => (off ? iso(t, off) : dt(t));
  const refId = fa.refFirst ? 'B' : 'C';
  const logId = fa.refFirst ? 'C' : 'B';
  const destCol = fa.family === 'usb' ? 'device' : fa.family === 'upload' ? 'domain' : 'recipient';
  const B: Artifact = { id: logId, kind: 'table', title: `${B_TITLE[fa.family]} (${zone})`, source: B_SOURCE[fa.family],
    lines: table(['time', 'host', 'user', destCol, 'detail'], bRows.map((x) => [fmt(x.t), ...x.cols])) };

  const today = fa.base;
  const ids = n.shuffle([21, 22, 23, 24, 25, 26, 27, 28, 29]).slice(0, fa.entries.length);
  const rows = fa.entries.map((e, i) => [`DH-${ids[i]}${n.int(0, 9)}`, e.retired ? `retired ${day(today - e.until * DAY)}` : ENTRY_TYPE[fa.family], e.dest, e.data, e.retired ? '-' : `until ${day(today - e.until * DAY)}`]);
  const R = referenceExhibit({ id: refId, title: 'Data-handling register: approved destinations', source: 'Data protection office register', columns: ['Entry', 'Type', 'Destination', 'Data', 'Valid'], rows: n.shuffle(rows) });
  const rLine = (pred: (c: string[]) => boolean) => R.lines.flatMap((l, i) => (i >= 2 && pred(cells(l)) ? [i + 1] : []));
  return { A, B, R, aRows, bRows, rLine };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Task text                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------------ */

const VERDICT = {
  plain: 'Data loss: the data left for a destination that no entry lists at all',
  ended: 'Data loss: the destination’s approval had ended before the transfer',
  class: 'Data loss: the destination is approved, but not for that class of data',
  benign: 'No data loss: an approved destination for that data, inside its approval',
  unknown: 'Inconclusive: the destination of the flagged transfer is not known yet',
  sabotage: 'Insider sabotage: the user deleted the source data after copying it out',
} as const;
type VerdictId = keyof typeof VERDICT;

const SCOPE = {
  none: 'The register has no entry at all for that destination',
  ended: 'The register lists that destination, but its approval had ended',
  class: 'The register lists that destination, but for the other data class',
  covers: 'The register lists that destination for that data, and it is current',
  unknown: 'That destination is unknown: the log paused while the data moved',
  retired: 'That destination is an entry the register marks as retired',
} as const;
type ScopeId = keyof typeof SCOPE;

const GAP_FILL: Record<Family, string> = {
  usb: 'Pull the device history that the host itself keeps for that period',
  upload: 'Pull the DNS resolver log for the host over that same period',
  mail: 'Pull the mail server’s own message trace for that same period',
};
const GAP_OTHER = {
  close: 'Close it as benign: no rows in the paused period means no transfer',
  escalate: 'Treat it as data loss now: a paused export proves someone hid it',
  wait: 'Wait for the user’s next transfer and judge the alert by that one',
  tune: 'Raise the rule’s threshold so that transfers of this size stop firing',
  reread: 'Read the destination from Exhibit A, which records it per transfer',
} as const;

const NEXT: { id: TriageId; text: string }[] = [
  { id: 'close-fp', text: 'Close as a false positive, cite the register entry, and tune the rule' },
  { id: 'escalate-contain', text: 'Escalate as an incident: contain the account and preserve the evidence' },
  { id: 'close-no-note', text: 'Close the alert without a note: the user works with this data every day' },
  { id: 'disable-rule', text: 'Disable the detection rule: staff move data like this all the time' },
  { id: 'suppress-host', text: 'Suppress all DLP alerts from that host for the next thirty days' },
  { id: 'keep-open', text: 'Keep the alert open and wait for another transfer before acting' },
];
const NEXT_WHY: Record<string, (b: boolean) => string> = {
  'close-fp': (b) => (b ? 'Correct (BN-1, BN-2): the register entry covers the destination, the data class and the date; record it and tune the rule for that destination only.' : 'Violates BN-3: nothing approves this transfer, so closing would dismiss a live data loss.'),
  'escalate-contain': (b) => (b ? 'Violates BN-4: an approved destination for that data is not an incident; containing the account fixes nothing.' : 'Correct (BN-3, BN-5, IR-1): sensitive data left for a destination nothing approves: contain the account and preserve the evidence for the investigation.'),
  'close-no-note': (b) => (b ? 'Violates BN-1: a false positive is closed with the reason and the register entry recorded.' : 'Violates BN-3: working with the data does not approve sending it to this destination.'),
  'disable-rule': (b) => (b ? 'Violates BN-2: tune narrowly for the approved destination; disabling the rule hides the next loss.' : 'Violates BN-5: this transfer is a true finding; disabling the rule would hide it and the next one.'),
  'suppress-host': (b) => (b ? 'Violates BN-2: suppressing the host hides unrelated transfers; exclude only the approved destination.' : 'Violates BN-5: suppressing the host hides the loss and any that follow.'),
  'keep-open': (b) => (b ? 'Violates BN-1: the evidence already explains the transfer; waiting adds nothing.' : 'Violates BN-3: the data has already left; waiting only delays containment.'),
};

const CLASS_CHOICES = (r: string) => [
  { id: 'cl-current', text: `A current approval in Exhibit ${r}` },
  { id: 'cl-ended', text: `An approval in Exhibit ${r} that had ended` },
  { id: 'cl-retired', text: `A retired entry in Exhibit ${r}` },
  { id: 'cl-none', text: `Not in Exhibit ${r}` },
];

const RULE = `rule DLP-4 fires when one transfer to a removable drive, a web upload or an external email carries ${PII_MIN} or more PII records or ${CHD_MIN} or more card numbers`;
const INTROS = [
  `The SIEM raised a data loss alert: ${RULE}. It fired once this morning.`,
  `A DLP alert needs triage: ${RULE}; it fired on one transfer.`,
  `Your shift starts with one open DLP alert: ${RULE}.`,
  `The privacy officer asks whether data left the organization: ${RULE}.`,
];
const CONTEXTS = [
  '%ORG% allows sensitive data to leave only for the destinations in Exhibit %R%, each for the data class it names and until its end date. Exhibit %R% is authoritative and complete.',
  'At %ORG%, the data protection office keeps every approved destination in Exhibit %R% with the data each may carry and its end date; it is authoritative and complete.',
  '%ORG% treats Exhibit %R% as the authoritative and complete list of registered devices and approved channels for PII and cardholder data.',
];
const TITLES = ['Data loss alert: did data leave?', 'DLP-4: one transfer to check', 'PII or card data on the move', 'Approved destination or data loss?'];

/* ------------------------------------------------------------------------------------------------------------------ */
/* Build                                                                                                              */
/* ------------------------------------------------------------------------------------------------------------------ */

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const k = DIFFICULTY[level];
  const X = exhibits(fa, n);
  const { A, B, R, aRows, bRows } = X;
  const kind = fa.kind;
  const benign = kind === 'benign'; const gapK = kind === 'gap';
  const RI = R.id; const BI = B.id;
  const [h0, h1, h2] = fa.hosts;
  const nOpts = (min: number) => Math.max(min, k.targets.minSingleOptions);
  const cap = <T,>(key: T, rest: T[], min: number) => [key, ...rest.slice(0, nOpts(min) - 1)];
  const aLine = (pred: (x: ARow) => boolean) => aRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const bLine = (pred: (x: BRow) => boolean) => bRows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const flagA = aLine((x) => x.tag === 'flag');
  const nearA = aLine((x) => x.tag === 'near');
  const shareA = aLine((x) => x.tag === 'share');
  const flagB = bLine((x) => x.tag === 'flag');
  const pauseB = bLine((x) => x.tag === 'pause');
  const destRef = X.rLine((c) => c[2] === fa.dest);
  const allRef = X.rLine((c) => c[2] === fa.others[0] || c[2] === fa.others[1]);
  const listed = `${fa.others[0]} and ${fa.others[1]}`;
  const e0 = fa.entries.find((e) => e.dest === fa.dest);
  const tag = { topic: 'ir' as const };
  const tasks: Task[] = [];
  const unit = UNIT[fa.cls];
  const flagTxt = `${fa.count} ${unit} (${fa.cls})`;
  const endDay = e0 ? day(fa.base - e0.until * DAY) : '';
  const tDay = day(fa.base);
  const what = fa.family === 'usb' ? 'device' : fa.family === 'upload' ? 'domain' : 'recipient';

  // 1. verdict (anchor)
  const vKey: VerdictId = gapK ? 'unknown' : kind;
  const vWhy: Record<VerdictId, string> = {
    plain: vKey === 'plain' ? `Correct: the transfer went to ${fa.dest}, which Exhibit ${RI} does not list.` : gapK ? 'The destination is unknown, so it cannot be called unlisted.' : `Exhibit ${RI} lists ${fa.dest}.`,
    ended: vKey === 'ended' ? `Correct: ${fa.dest} was approved only until ${endDay}; the transfer was on ${tDay}.` : kind === 'plain' ? `Exhibit ${RI} has no entry for ${fa.dest} that could have ended.` : gapK ? 'An approval cannot be judged for an unknown destination.' : `The entry for ${fa.dest} runs until ${endDay}.`,
    class: vKey === 'class' ? `Correct: ${fa.dest} is approved for ${e0?.data} only; the transfer carried ${fa.cls}.` : kind === 'plain' ? `No entry approves ${fa.dest} for any data class.` : gapK ? 'The data class is known, but the destination is not.' : `The entry for ${fa.dest} covers ${e0?.data}, which includes ${fa.cls}.`,
    benign: vKey === 'benign' ? `Correct (BN-1, BN-3): ${fa.dest} is approved for ${e0?.data} until ${endDay}, and the transfer carried ${fa.cls}.` : kind === 'plain' ? `Without an entry for ${fa.dest}, nothing approves the transfer.` : kind === 'ended' ? `The approval ended ${endDay}.` : kind === 'class' ? `The approval covers ${e0?.data}, not ${fa.cls}.` : 'Nothing shows an approved destination: Exhibit B paused during the transfer.',
    unknown: vKey === 'unknown' ? `Correct (AN-1): Exhibit ${BI} paused before the transfer and resumed after it, so the ${what} is unknown.` : `Exhibit ${BI} names the ${what} of the flagged transfer.`,
    sabotage: 'Nothing in the exhibits shows a deletion; the question is where the data went.',
  };
  vWhy.benign = vWhy.benign.replace('Exhibit B paused', `Exhibit ${BI} paused`);
  const vPl: VerdictId = benign ? 'class' : kind === 'class' ? 'benign' : kind === 'ended' ? 'benign' : kind === 'plain' ? 'ended' : 'benign';
  const vRest: VerdictId[] = [vPl, ...n.shuffle((Object.keys(VERDICT) as VerdictId[]).filter((x) => x !== vKey && x !== vPl))];
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', BI, RI], concept: benign ? 'alert-tuning' : 'dlp',
    prompt: 'Correlate the exhibits and apply the register. Which conclusion is best supported?',
    options: cap(vKey, vRest, 4).map((id) => ({ id: `v-${id}`, text: VERDICT[id], why: vWhy[id] })), correct: `v-${vKey}`,
    rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'AN-3'] : ['BN-3', 'BN-5'],
    reason: gapK ? `${h0.user} sent ${flagTxt} by ${CHANNEL[fa.family]}, but Exhibit ${BI} paused around it, so nothing names the ${what}. Exhibit ${RI} lists destinations such as ${listed}, but it can be applied only once the destination is known: report a gap.`
      : `${h0.user} sent ${flagTxt} by ${CHANNEL[fa.family]}; Exhibit ${BI} shows the ${what} ${fa.dest}. ${kind === 'plain' ? `Exhibit ${RI} lists ${listed}, but not it.` : kind === 'ended' ? `Its approval ended ${endDay}.` : kind === 'class' ? `It is approved for ${e0?.data} only.` : `It is approved for ${e0?.data} until ${endDay}.`}`,
    takeaway: 'A DLP match says what data moved; the register says whether that destination may receive that data on that date.',
    hints: ['Find the transfer that fired the rule in Exhibit A.', `Read its ${what} in Exhibit ${BI}, then look it up in Exhibit ${RI}.`],
    evidence: [ev('A', flagA), ev(BI, gapK ? pauseB : flagB), ev(RI, kind === 'plain' || gapK ? allRef : destRef)].filter((e) => e.lines.length),
    plausible: [`v-${vPl}`] }, o));

  // 2. gap (L3 gap anchor 2)
  if (gapK) {
    const opts: Opt[] = [
      { id: 'g-fill', text: GAP_FILL[fa.family], why: `Correct (AN-2): that source recorded the same period independently of the paused export and names the ${what}.` },
      { id: 'g-close', text: GAP_OTHER.close, why: 'Violates AN-1: no rows while the export was paused means nothing was collected, not that nothing was sent.' },
      { id: 'g-escalate', text: GAP_OTHER.escalate, why: 'Violates AN-3: the pause is not evidence; the register decides once the destination is known.' },
      { id: 'g-wait', text: GAP_OTHER.wait, why: 'Violates AN-2: this transfer can be settled now from an independent source.' },
      { id: 'g-tune', text: GAP_OTHER.tune, why: 'Violates BN-2: nothing shows the transfer was approved; raising the threshold hides real losses.' },
      { id: 'g-reread', text: GAP_OTHER.reread, why: `Exhibit A records the channel, the match and the count, not the ${what}.` },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', BI, RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `Exhibit ${BI} paused around the flagged transfer. What should the analyst do before deciding?`,
      options: cap(opts[0], opts.slice(1), 4), correct: 'g-fill',
      reason: `The rows where Exhibit ${BI} paused and resumed${fa.offset ? ' (convert its local times to UTC)' : ''} span the transfer by ${h0.user} in Exhibit A, so the ${what} is unknown. Fill the gap from a source that recorded the same period.`,
      takeaway: 'Missing events during an outage are unknown, not absent; fill the gap from an independent source.',
      hints: [`Find the paused and resumed rows in Exhibit ${BI} and convert them to UTC.`, `Which other source names the ${what} for that period?`],
      evidence: [ev('A', flagA), ev(BI, pauseB)], plausible: ['g-close', 'g-escalate'] }, o));
  }

  // 3. source (which user fired the rule)
  {
    const pool = [0, 1, 2, ...n.shuffle(fa.hosts.map((_, i) => i).slice(3))];
    const why = (i: number) => i === 0 ? `Correct: ${h0.user} sent ${flagTxt} by ${CHANNEL[fa.family]}, over the rule’s threshold.`
      : i === 1 ? `${h1.user} sent ${fa.nearCount} ${UNIT[fa.nearCls]}: under the ${fa.nearCls === 'PII' ? PII_MIN : CHD_MIN} the rule needs.`
        : i === 2 ? `${h2.user} copied ${fa.shareCount} PII records to an internal share, a channel the rule does not count.`
          : `${fa.hosts[i].user} moved only a few records or none.`;
    tasks.push(single({ ...tag, id: 'source', exhibitRefs: ['A'], concept: 'dlp',
      prompt: 'Apply the rule in the scenario to Exhibit A. Whose transfer fired it?',
      options: pool.slice(0, nOpts(4)).map((i) => ({ id: i === 0 ? 's-key' : `s-${i}`, text: fa.hosts[i].user, why: why(i) })), correct: 's-key',
      reason: `Only ${h0.user}’s transfer meets the rule: ${flagTxt} by ${CHANNEL[fa.family]}. ${h1.user} stayed under the threshold, and ${h2.user}’s large copy went to an internal share.`,
      takeaway: 'Apply each part of the rule: the channel, the data class and the count in one transfer.',
      hints: ['Filter Exhibit A on the three channels the rule names.', 'Compare each count with the threshold for its data class.'],
      evidence: [ev('A', [...flagA, ...nearA, ...shareA].sort((a, b) => a - b))], plausible: ['s-2'] }, o));
  }

  // 4. data (which part of the rule)
  {
    const fmt = (c: Cls, x: number) => `${c}, ${x} items, in one transfer`;
    const opts: Opt[] = [
      { id: 'd-key', text: fmt(fa.cls, fa.count), why: `Correct: ${h0.user}’s ${CHANNEL[fa.family]} carried ${flagTxt}; the rule needs ${fa.cls === 'PII' ? PII_MIN : CHD_MIN}.` },
      { id: 'd-near', text: fmt(fa.nearCls, fa.nearCount), why: `That is ${h1.user}’s transfer, under the threshold.` },
      { id: 'd-share', text: fmt('PII', fa.shareCount), why: `That is ${h2.user}’s copy to an internal share, which the rule does not count.` },
    ];
    const seenTxt = new Set(opts.map((x) => x.text));
    for (const x of n.shuffle(aRows.filter((y) => y.tag === 'noise' && y.data !== '-'))) {
      const t = fmt(x.data as Cls, Number(x.items));
      if (seenTxt.has(t)) continue;
      seenTxt.add(t);
      opts.push({ id: `d-${opts.length}`, text: t, why: `${x.items} ${x.data} items in one ${x.channel} by ${fa.hosts[x.h].user} is well under the threshold.` });
    }
    tasks.push(single({ ...tag, id: 'data', exhibitRefs: ['A'], concept: 'dlp',
      prompt: 'Which match in Exhibit A meets the rule in the scenario?',
      options: cap(opts[0], opts.slice(1), 3), correct: 'd-key',
      reason: `The rule counts one transfer by removable drive, web upload or external email; only ${h0.user}’s carries ${flagTxt}, at or over the threshold.`,
      takeaway: 'Thresholds apply per data class and per transfer, on the channels the rule names.',
      hints: ['Read the match and items columns.', 'Check the channel of each large match.'],
      evidence: [ev('A', [...flagA, ...nearA, ...shareA].sort((a, b) => a - b))], plausible: ['d-share'] }, o));
  }

  // 5. scope (register)
  const sKey: ScopeId = gapK ? 'unknown' : kind === 'plain' ? 'none' : kind === 'ended' ? 'ended' : kind === 'class' ? 'class' : 'covers';
  {
    const sWhy: Record<ScopeId, string> = {
      none: sKey === 'none' ? `Correct: Exhibit ${RI} has no entry for ${fa.dest}.` : gapK ? 'The destination is unknown, listed or not.' : `Exhibit ${RI} lists ${fa.dest}.`,
      ended: sKey === 'ended' ? `Correct: the entry for ${fa.dest} ran until ${endDay}; the transfer was on ${tDay}.` : kind === 'plain' ? `There is no entry for ${fa.dest} to end.` : gapK ? 'No end date applies to an unknown destination.' : `The entry for ${fa.dest} runs until ${endDay}.`,
      class: sKey === 'class' ? `Correct: the entry for ${fa.dest} covers ${e0?.data}; the transfer carried ${fa.cls}.` : kind === 'plain' ? `No entry covers ${fa.dest} for any data.` : gapK ? 'The data class cannot be checked against an unknown destination.' : `The entry for ${fa.dest} covers ${e0?.data}.`,
      covers: sKey === 'covers' ? `Correct: ${fa.dest} is approved for ${e0?.data} until ${endDay}.` : kind === 'plain' ? `With no entry for ${fa.dest}, nothing covers the transfer.` : kind === 'ended' ? `The approval ended ${endDay}.` : kind === 'class' ? `The entry for ${fa.dest} covers ${e0?.data}, not ${fa.cls}.` : 'The destination is unknown, so no entry can be confirmed.',
      unknown: sKey === 'unknown' ? `Correct (AN-1): the paused and resumed rows in Exhibit ${BI} span the transfer.` : `Exhibit ${BI} names the ${what}.`,
      retired: `The retired entry is ${fa.entries.find((e) => e.retired)!.dest}, not the destination of this transfer.`,
    };
    const sRest = ([...(gapK ? ['covers', 'none'] : []), 'none', 'ended', 'class', 'covers', 'retired', ...(gapK ? [] : ['unknown'])] as ScopeId[]).filter((x, i, a) => x !== sKey && a.indexOf(x) === i);
    tasks.push(single({ ...tag, id: 'scope', exhibitRefs: ['A', BI, RI], concept: 'false-positive-triage', rules: ['BN-3', 'BN-5'],
      prompt: `Use Exhibit ${RI}. Which statement about the destination of the flagged transfer is accurate?`,
      options: cap(sKey, sRest, 4).map((id) => ({ id: `sc-${id}`, text: SCOPE[id], why: sWhy[id] })), correct: `sc-${sKey}`,
      reason: gapK ? `Exhibit ${BI} paused before the transfer and resumed after it, so it names no ${what}, and Exhibit ${RI} (which lists ${listed} among others) cannot be applied yet.`
        : `Exhibit ${BI} shows ${fa.dest}. ${kind === 'plain' ? `Exhibit ${RI} lists ${listed}, but not it.` : `Exhibit ${RI} lists it for ${e0?.data} until ${endDay}; the transfer carried ${fa.cls} on ${tDay}.`}`,
      takeaway: 'An approval covers a destination, a data class and a period; anything else is outside it.',
      hints: [`Join the transfer time to Exhibit ${BI} for the ${what}.`, `Look the ${what} up in Exhibit ${RI}.`],
      evidence: [ev('A', flagA), ev(BI, gapK ? pauseB : flagB), ev(RI, kind === 'plain' || gapK ? allRef : destRef)].filter((e) => e.lines.length),
      plausible: [sKey === 'none' ? 'sc-ended' : sKey === 'ended' ? 'sc-covers' : sKey === 'class' ? 'sc-covers' : sKey === 'covers' ? 'sc-class' : 'sc-covers'] }, o));
  }

  // 6. trace
  if (!gapK) {
    const inB = [...new Set(bRows.filter((x) => x.tag !== 'pause').map((x) => x.cols[2]))].filter((d) => d !== fa.dest);
    const pool = [...new Set([fa.others[0], ...n.shuffle(inB), ...n.shuffle(fa.others.slice(1, 4))])].filter((d) => d !== fa.dest);
    const tWhy = (d: string) => d === fa.dest ? `Correct: the Exhibit ${BI} row for ${h0.user} at the transfer time names ${d}.`
      : d === fa.others[0] ? `${d} received ${h1.user}’s smaller transfer.` : inB.includes(d) ? `${d} appears in Exhibit ${BI} for other activity, not the flagged transfer.` : `${d} is in Exhibit ${RI}, but no row of Exhibit ${BI} names it.`;
    tasks.push(single({ ...tag, id: 'trace', exhibitRefs: ['A', BI], concept: 'log-correlation',
      prompt: `Join Exhibit A to Exhibit ${BI}. Which ${what} received the flagged transfer?`,
      options: cap(fa.dest, pool, 4).map((d, i) => ({ id: i === 0 ? 't-key' : `t-${i}`, text: d, why: tWhy(d) })), correct: 't-key',
      reason: `Exhibit A gives the user and the time of the transfer; the Exhibit ${BI} row for ${h0.user} at that time${fa.offset ? ' (after converting to UTC)' : ''} names ${fa.dest}.`,
      takeaway: 'Join on the user and the time together; the same user’s other activity is not the transfer.',
      hints: ['Note the user and the time of the flagged transfer in Exhibit A.', `Find the row in Exhibit ${BI} for that user at that time.`],
      evidence: [ev('A', flagA), ev(BI, flagB)], plausible: ['t-1'] }, o));
  }

  // 7. disposition
  if (!gapK) {
    const d = bestDisposition(NEXT.map((x) => x.id), { benign });
    const shown = [NEXT.find((x) => x.id === d.best)!, ...NEXT.filter((x) => x.id !== d.best)].slice(0, nOpts(4));
    tasks.push(single({ ...tag, id: 'next', exhibitRefs: ['A', BI, RI], concept: benign ? 'alert-tuning' : 'containment-vs-eradication',
      prompt: `Use the exhibits and Exhibit ${RI}. What should the analyst do with this alert?`, options: shown.map((x) => ({ id: `n-${x.id}`, text: x.text, why: NEXT_WHY[x.id](benign) })), correct: `n-${d.best}`,
      rules: benign ? ['BN-1', 'BN-2', 'BN-4'] : ['BN-3', 'BN-5', 'IR-1'],
      reason: benign ? `The entry for ${fa.dest} covers ${fa.cls} until ${endDay}: close as a false positive with that entry as the reason, and tune the rule for that destination only.`
        : `Sensitive data left for ${kind === 'plain' ? `${fa.dest}, which Exhibit ${RI} does not list (it lists ${listed})` : 'a destination that no current approval covers for that data'}: escalate, contain ${h0.user}’s account and preserve the evidence.`,
      takeaway: benign ? 'Close benign alerts with the evidence recorded, then tune narrowly.' : 'Data that left without approval is an incident: contain, preserve and scope it.',
      hints: [`Decide first whether Exhibit ${RI} approves the transfer.`, 'Which option follows the triage rules for that verdict?'],
      evidence: [ev('A', flagA), ev(BI, flagB), ev(RI, kind === 'plain' ? allRef : destRef)].filter((e) => e.lines.length), plausible: [benign ? 'n-escalate-contain' : 'n-close-fp'] }, o));
  }

  // 8. classify destinations
  const seen = [...new Set(bRows.filter((x) => x.tag !== 'pause').map((x) => x.cols[2]))];
  const entryOf = (d: string) => fa.entries.find((e) => e.dest === d);
  const statusOf = (d: string) => { const e = entryOf(d); return !e ? 'cl-none' : e.retired ? 'cl-retired' : e.until > 0 ? 'cl-ended' : 'cl-current'; };
  const want = level === 1 ? 4 : level === 2 ? 5 : 6;
  const ordered = [...seen.filter((d) => d === fa.dest), ...n.shuffle(seen.filter((d) => d !== fa.dest))];
  const clRows = ordered.slice(0, want);
  const clWhy = (d: string) => { const e = entryOf(d); return !e ? `Exhibit ${RI} does not list ${d}.` : e.retired ? `Exhibit ${RI} marks ${d} as retired.` : e.until > 0 ? `The entry for ${d} ended ${day(fa.base - e.until * DAY)}, before the transfers.` : `The entry for ${d} runs until ${day(fa.base - e.until * DAY)}.`; };
  const clRef = X.rLine((c) => clRows.includes(c[2]));
  const firstB = (d: string) => bLine((x) => x.cols[2] === d)[0];
  tasks.push(rowsTask('dropdown', { ...tag, id: 'class', exhibitRefs: [BI, RI], concept: 'dlp',
    prompt: `Classify each ${what} in Exhibit ${BI} by Exhibit ${RI} on the day of the transfers.`, choices: CLASS_CHOICES(RI),
    rows: clRows.map((d, i) => ({ id: `row-${i}`, label: d, correct: statusOf(d), why: clWhy(d) })),
    reason: 'An entry approves a destination only while it is current; an ended or retired entry, or no entry, approves nothing.',
    takeaway: 'Check the type and the end date of every entry, not only whether the destination is listed.',
    hints: [`Look each ${what} up in Exhibit ${RI}.`, 'Compare the end date with the day of the transfers.'],
    evidence: [ev(BI, clRows.map(firstB).filter((x) => x !== undefined).sort((a, b) => a - b)), ...(clRef.length ? [ev(RI, clRef)] : [])], plausible: ['cl-ended'] }, o));

  const sub = (s: string) => s.replace(/%ORG%/g, fa.org).replace(/%R%/g, RI);
  const ph = r.phrase;
  const verdictLine = gapK ? `${h0.user} sent ${flagTxt} by ${CHANNEL[fa.family]}, but the ${what} is unknown until another source fills the gap.`
    : benign ? `${h0.user} sent ${flagTxt} to ${fa.dest}, approved for that data: a false positive.`
      : `${h0.user} sent ${flagTxt} to ${fa.dest}, which no current approval covers for ${fa.cls}: data loss.`;
  return {
    templateId: 'ir-dlp', title: ph.pick(TITLES), intro: ph.pick(INTROS), context: sub(ph.pick(CONTEXTS)),
    variant: kind, artifacts: fa.refFirst ? [A, R, B] : [A, B, R], tasks,
    walkthrough: [
      { text: `Apply the rule to Exhibit A: only ${h0.user}’s ${CHANNEL[fa.family]} carried enough (${flagTxt}).`, evidenceRefs: [ev('A', flagA)] },
      { text: gapK ? `Exhibit ${BI} paused around the transfer: report the gap and fill it from another source (AN-1, AN-2).` : `Join to Exhibit ${BI}: the ${what} was ${fa.dest}.`, evidenceRefs: [ev(BI, gapK ? pauseB : flagB)] },
      { text: gapK ? 'Do not decide until the destination is known.' : `Apply Exhibit ${RI}: ${kind === 'plain' ? 'no entry' : kind === 'ended' ? 'the approval had ended' : kind === 'class' ? 'approved for the other data class' : 'approved for that data and current'}.`, evidenceRefs: [ev(RI, kind === 'plain' || gapK ? allRef : destRef)] },
      { text: 'Common traps: a transfer just under the threshold, a large copy to an internal share, an ended or retired entry, and an approval for the other data class.' },
    ],
    meta: {
      falsePositives: Math.min(k.falsePositives[1], Math.max(k.falsePositives[0], level === 1 ? 1 : 2)), mixedFormat: fa.offset !== 0,
      outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined, verdict: verdictLine,
    },
    fingerprint: [`ir-dlp:${fa.family}:${kind}`, h0.name, String(fa.base)],
  };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Independent solver                                                                                                 */
/* ------------------------------------------------------------------------------------------------------------------ */

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const R = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Destination'));
  const A = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('channel'));
  const B = seg.artifacts.find((a) => a !== R && a !== A);
  if (!A || !B || !R) return { keys, problems: ['missing exhibits'] };
  const rRows = R.lines.slice(2).map(cells).filter((c) => c.length >= 5);
  if (!rRows.length) return { keys, problems: [`Exhibit ${R.id} has no rows`] };
  const rm = /carries (\d+) or more PII records or (\d+) or more card numbers/.exec(seg.intro);
  if (!rm) return { keys, problems: ['intro states no rule'] };
  const need: Record<string, number> = { PII: Number(rm[1]), CHD: Number(rm[2]) };
  const counted = ['removable drive', 'web upload', 'external email'];
  const aRows = A.lines.slice(2).map(cells).map((c) => ({ t: parseIso(`${c[0].replace(' ', 'T')}Z`)!, d: c[0].slice(0, 10), user: c[2], channel: c[3], match: c[4], items: Number(c[5]) || 0 }));
  const fired = aRows.filter((x) => counted.includes(x.channel) && need[x.match] !== undefined && x.items >= need[x.match]);
  if (fired.length !== 1) return { keys, problems: [`expected one transfer to fire, found ${fired.length}`] };
  const f0 = fired[0];
  const bRows = B.lines.slice(2).map(cells).map((c) => ({ t: parseIso(c[0].includes('T') ? c[0] : `${c[0].replace(' ', 'T')}Z`)!, user: c[2], dest: c[3], detail: c[4] }));
  const pauses = bRows.filter((x) => /paused|resumed/.test(x.detail));
  const gap = pauses.length === 2 && pauses[0].t <= f0.t && pauses[1].t >= f0.t;
  const at = bRows.filter((x) => !pauses.includes(x) && x.user === f0.user && x.t >= f0.t && x.t <= f0.t + 10 * SEC);
  if (!gap && at.length !== 1) problems.push(`trace: ${at.length} rows at the transfer time`);
  const dest = at[0]?.dest ?? '';
  const entry = (d: string) => rRows.find((c) => c[2] === d);
  const e = entry(dest);
  const until = e?.[4].replace(/^until /, '') ?? '';
  const covers = (data: string) => data.split(', ').includes(f0.match);
  const sId: ScopeId = gap ? 'unknown' : !e || /^retired/.test(e[1]) ? 'none' : until < f0.d ? 'ended' : !covers(e[3]) ? 'class' : 'covers';
  const vId: VerdictId = sId === 'unknown' ? 'unknown' : sId === 'none' ? 'plain' : sId === 'ended' ? 'ended' : sId === 'class' ? 'class' : 'benign';
  const byText = (id: string, text: string) => { const t = seg.tasks.find((x) => x.id === id); if (!t) return; const o = optionByText(t, text); if (o) keys[id] = { ids: [o] }; else problems.push(`${id}: no option "${text}"`); };
  byText('verdict', VERDICT[vId]);
  byText('source', f0.user);
  byText('data', `${f0.match}, ${f0.items} items, in one transfer`);
  byText('scope', SCOPE[sId]);
  if (seg.tasks.some((x) => x.id === 'trace') && dest) byText('trace', dest);
  if (seg.tasks.some((x) => x.id === 'gap')) {
    const t = seg.tasks.find((x) => x.id === 'gap')!;
    const fill = Object.values(GAP_FILL).map((x) => optionByText(t, x)).filter(Boolean);
    if (gap && fill.length === 1) keys.gap = { ids: [fill[0]!] }; else problems.push('gap: no pause spans the transfer');
  }
  const next = seg.tasks.find((x) => x.id === 'next');
  if (next) {
    const acts = next.options.map((x) => ({ id: x.id, a: classifyTriage(x.text) }));
    if (acts.some((x) => !x.a)) problems.push('next: an option does not read as a disposition');
    const dd = bestDisposition(acts.flatMap((x) => (x.a ? [x.a] : [])), { benign: vId === 'benign' });
    const hit = acts.filter((x) => x.a === dd.best);
    if (hit.length === 1) keys.next = { ids: [hit[0].id] }; else problems.push('next: rules do not give exactly one answer');
  }
  const cls = seg.tasks.find((x) => x.id === 'class');
  if (cls) keys.class = { rows: Object.fromEntries((cls.rows ?? []).map((row) => {
    const d = row.label;
    if (!bRows.some((x) => x.dest === d)) { problems.push(`class: ${d} not in Exhibit B`); return [row.id, '?']; }
    const c = entry(d);
    const i = !c ? 3 : /^retired/.test(c[1]) ? 2 : c[4].replace(/^until /, '') < f0.d ? 1 : 0;
    return [row.id, choiceByLabel(cls, CLASS_CHOICES(R.id)[i].text) ?? '?'];
  })) };
  return { keys, problems };
}

export const dlp: PbqTemplate<Facts> = {
  id: 'ir-dlp', version: 1, topic: 'ir', domain: 'Incident Response and Management', name: 'Data loss alerts: removable media, uploads and external email against the data-handling register',
  concepts: ['dlp', 'exfiltration', 'log-correlation', 'false-positive-triage', 'alert-tuning', 'collection-gap', 'containment-vs-eradication'],
  variants: ['plain', 'ended', 'class', 'benign', 'gap'],
  provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
