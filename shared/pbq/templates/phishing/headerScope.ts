/**
 * Phishing 1: header analysis (origin IP, SPF/DKIM/DMARC alignment) and campaign scoping from a message trace and a
 * proxy log (clicks vs link-scanner prefetches vs credential submissions).
 */
import { DIFFICULTY } from '../../difficulty';
import { aligned, authResultsLine, dmarcPass, parseAuthResults, receivedLine, type AuthResults, type Hop } from '../../engines/email';
import { cells } from '../../engines/log';
import { BENIGN_DOMAINS, DOC_NETS, EXT_DOMAINS, ORGS, PRIVATE_NETS, distinct, fakeHash, username } from '../../engines/pools';
import { drawBaseTime, dt, rfc5322, MIN, SEC } from '../../engines/time';
import { classifyAction, lifecycleOrder, type ActionId } from '../../rules/ir';
import type { Streams } from '../../rng';
import { joinList, table } from '../../text';
import { choiceByLabel } from '../../solverView';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView } from '../../types';
import { ev, multi, ordering, rowsTask, single, type Opt } from '../helpers';

type Fate = 'quarantined' | 'ignored' | 'scanned' | 'clicked' | 'submitted';
interface Rcpt { user: string; ip: string; fate: Fate }
interface Facts {
  variant: 'spf-fail' | 'unaligned'; org: string; domain: string; phishDomain: string; relayDomain: string; originIp: string; senderLanIp: string;
  mx: string; mxIp: string; mbx: string; gwIp: string; rcpts: Rcpt[]; base: number; lure: string; offset: number; level: Level;
  /** Public address of the sender's submission server: written only by servers the attacker controls. */
  submitIp: string;
}
const LURES = ['Action required: password expires today', 'Shared document: Q3 bonus schedule', 'Mailbox storage full: verify account', 'Payroll update needs your confirmation', 'Unusual sign-in detected on your account'];

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const [org, , domain] = core ? [core.org, core.industry, core.domain] : f.pick(ORGS);
  const net = core ? core.internalNet.replace(/\.0\/24$/, '') : f.pick(PRIVATE_NETS);
  const [phishDomain, relayDomain] = f.sample(EXT_DOMAINS, 2);
  const nFp = f.int(k.falsePositives[0], k.falsePositives[1]);
  const names = distinct(12, () => username(f)).filter((u) => !core || !core.users.some((x) => x.name === u)).slice(0, 10);
  if (core) names.unshift(core.users[0].name, core.users[1].name);
  const hosts = distinct(12, () => f.int(20, 240));
  const fates: Fate[] = ['submitted', 'clicked', 'quarantined', 'ignored', 'ignored', ...Array(nFp).fill('scanned'), ...(level >= 2 ? ['submitted' as Fate] : [])];
  const rcpts = fates.map((fate, i) => ({ user: names[i], ip: core && i < 2 ? core.users[i].ip : `${net}.${hosts[i]}`, fate }));
  const out: Facts = {
    variant: f.chance(0.5) ? 'spf-fail' : 'unaligned', org, domain, phishDomain, relayDomain,
    originIp: core?.actorIp ?? `${f.pick(DOC_NETS)}.${f.int(2, 254)}`, senderLanIp: `192.168.${f.int(0, 9)}.${f.int(2, 250)}`,
    mx: `mx0${f.int(1, 3)}.${domain}`, mxIp: `${net}.${f.int(2, 9)}`, mbx: `mbx0${f.int(1, 4)}.${domain}`, gwIp: `${net}.${f.int(250, 254)}`,
    rcpts: f.shuffle(rcpts), base: core?.baseTime ?? drawBaseTime(f), lure: f.pick(LURES), offset: level === 3 ? f.pick([-300, -240, 180, 330]) : 0, level,
    submitIp: '',
  };
  // Drawn last so the facts above stay as they were for every seed.
  const origin = out.originIp;
  out.submitIp = distinct(3, () => `${f.pick(DOC_NETS)}.${f.int(2, 254)}`).find((ip) => ip !== origin && ip !== core?.actorIp2)!;
  return out;
}

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const t0 = fa.base;
  const relayHost = `mail.${fa.relayDomain}`;
  const submitHost = `smtp.${fa.relayDomain}`;
  // Newest first. Only the top two lines were written by servers in the organization's own domain; the two below them
  // (a submission server and its outbound relay) were written by servers the sender controls.
  const hops: Hop[] = [
    { fromName: fa.mx, fromIp: fa.mxIp, by: fa.mbx, t: t0 + 4 * SEC, offsetMin: 0, id: fakeHash(n, 32).slice(0, 10), proto: 'SMTP' },
    { fromName: relayHost, fromIp: fa.originIp, by: fa.mx, t: t0 + 2 * SEC, offsetMin: 0, id: fakeHash(n, 32).slice(0, 10), proto: 'ESMTPS' },
    { fromName: submitHost, fromIp: fa.submitIp, by: relayHost, t: t0 + 1 * SEC, offsetMin: fa.offset, id: fakeHash(n, 32).slice(0, 10), proto: 'ESMTPS' },
    { fromName: `[${fa.senderLanIp}]`, fromIp: fa.senderLanIp, by: submitHost, t: t0, offsetMin: fa.offset, id: fakeHash(n, 32).slice(0, 10), proto: 'ESMTPSA' },
  ];
  const spoofFrom = fa.domain;
  const auth: AuthResults = fa.variant === 'spf-fail'
    ? { server: fa.mx, spf: 'fail', spfIp: fa.originIp, mailfrom: spoofFrom, dkim: 'none', dmarc: 'fail', policy: 'quarantine', headerFrom: spoofFrom }
    : { server: fa.mx, spf: 'pass', spfIp: fa.originIp, mailfrom: fa.relayDomain, dkim: 'pass', dkimDomain: fa.relayDomain, dmarc: 'fail', policy: 'quarantine', headerFrom: spoofFrom };
  // A DKIM pass needs a signature in the message: the sender's relay signs with its own domain (d=), not the From domain.
  const dkimSig = auth.dkim === 'pass' ? [`DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=${auth.dkimDomain}; s=s1; h=from:to:subject:date:message-id; bh=${fakeHash(n, 32).slice(0, 22)}=; b=${fakeHash(n, 32).slice(0, 24)}...`] : [];
  const A = { id: 'A', kind: 'email' as const, ordered: false, title: `Headers of the reported message "${fa.lure}"`, source: 'Message source (headers only)', lines: [
    `Return-Path: <bounce@${auth.mailfrom}>`, ...hops.map(receivedLine), authResultsLine(auth), ...dkimSig,
    `From: "IT Service Desk" <it-support@${spoofFrom}>`, `Reply-To: helpdesk@${fa.phishDomain}`, `To: undisclosed-recipients:;`,
    `Subject: ${fa.lure}`, `Date: ${rfc5322(t0 - 1 * SEC, fa.offset)}`, `Message-ID: <${fakeHash(n, 32).slice(0, 16)}@${relayHost}>`,
  ] };
  // The header shows dmarc=fail with p=quarantine while most copies reached the inbox: the title explains why (a phased
  // rollout that enforces the policy only for a pilot group), so the exhibits do not contradict each other.
  const B = { id: 'B', kind: 'table' as const, title: 'Mail gateway message trace for this campaign (DMARC quarantine is enforced only for the pilot group so far)', source: 'Gateway trace', lines: table(['Recipient', 'Delivery', 'Message ID'], fa.rcpts.map((x) => [`${x.user}@${fa.domain}`, x.fate === 'quarantined' ? 'Quarantined' : 'Delivered to inbox', A.lines[A.lines.length - 1].replace('Message-ID: ', '')])) };
  // Proxy log.
  type P = { t: number; seq: number; ip: string; user: string; method: string; url: string; status: number; bytes: number; ua: string };
  const P: P[] = [];
  let seq = 0;
  const phishUrl = (u: string) => `https://${fa.phishDomain}/reset?u=${u}`;
  for (const x of fa.rcpts) {
    if (x.fate === 'quarantined' || x.fate === 'ignored') continue;
    const tc = t0 + n.int(3, 40) * MIN + n.int(0, 59) * SEC;
    if (x.fate === 'scanned') { P.push({ t: t0 + n.int(10, 50) * SEC, seq: seq++, ip: fa.gwIp, user: '-', method: 'GET', url: phishUrl(x.user), status: 200, bytes: n.int(4000, 6000), ua: 'url-scanner/2.1' }); continue; }
    P.push({ t: tc, seq: seq++, ip: x.ip, user: x.user, method: 'GET', url: phishUrl(x.user), status: 200, bytes: n.int(4000, 6000), ua: 'Mozilla/5.0' });
    if (x.fate === 'submitted') P.push({ t: tc + n.int(25, 90) * SEC, seq: seq++, ip: x.ip, user: x.user, method: 'POST', url: `https://${fa.phishDomain}/reset/submit`, status: 302, bytes: n.int(300, 600), ua: 'Mozilla/5.0' });
  }
  const others = fa.rcpts.filter((x) => x.fate !== 'quarantined');
  const nNoise = Math.max(n.int(DIFFICULTY[level].noise[0], DIFFICULTY[level].noise[1]), 9 - P.length);
  for (let i = 0; i < nNoise; i++) { const x = n.pick(others); P.push({ t: t0 + n.int(-20, 60) * MIN + n.int(0, 59) * SEC, seq: seq++, ip: x.ip, user: x.user, method: 'GET', url: `https://${n.pick(BENIGN_DOMAINS)}/`, status: 200, bytes: n.int(2000, 90000), ua: 'Mozilla/5.0' }); }
  P.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const C = { id: 'C', kind: 'log' as const, title: 'Web proxy log (times UTC)', source: 'Forward proxy', lines: P.map((p) => `${dt(p.t)} ${p.ip} ${p.user} ${p.method} ${p.url} ${p.status} ${p.bytes} "${p.ua}"`) };
  const mxLine = A.lines.findIndex((l) => l.includes(`[${fa.originIp}]) by ${fa.mx}`)) + 1;
  const arLine = A.lines.findIndex((l) => l.startsWith('Authentication-Results:')) + 1;
  const cl = (pred: (p: P) => boolean) => P.flatMap((p, i) => (pred(p) ? [i + 1] : []));
  const tag = { topic: 'phishing' as const };
  const tasks = [];

  // 1. origin IP
  const ipOpts: Opt[] = [
    { id: 'o-real', text: fa.originIp, why: `Correct: ${fa.mx} recorded the connection from ${fa.originIp}; it is the first hop your own server observed.` },
    { id: 'o-lan', text: fa.senderLanIp, why: `${fa.senderLanIp} is a private address written by the sender’s own submission server; it cannot be verified and is not routable.` },
    { id: 'o-mx', text: fa.mxIp, why: `${fa.mxIp} is your internal MX handing the message to the mailbox server.` },
    { id: 'o-sub', text: fa.submitIp, why: `${fa.submitIp} appears in a Received line written by ${relayHost}, a server outside your organization; whoever runs it could have written any address there.` },
  ];
  tasks.push(single({ ...tag, id: 'origin', exhibitRefs: ['A'], concept: 'received-chain', prompt: 'Received lines written by servers outside your organization can be forged. Based on Exhibit A, which originating IP address is the most trustworthy?', options: ipOpts, correct: 'o-real',
    reason: `Each hop adds its Received header above the existing ones, so the bottom ones are closest to the sender but are written by servers you do not control. The header added by ${fa.mx} shows ${fa.originIp}, the first hop recorded by your own infrastructure.`,
    takeaway: 'Trust the Received line your own MX wrote; lines below it can be forged.',
    hints: ['Read the Received headers from the bottom up.', 'Which header was added by a server in your own domain?'],
    evidence: [ev('A', [mxLine])], plausible: ['o-sub', 'o-lan'] }, o));

  // 2. why DMARC failed
  const spfFail = fa.variant === 'spf-fail';
  const dOpts: Opt[] = [
    { id: 'd-spf', text: `SPF failed for ${spoofFrom} and the message had no DKIM signature`, why: spfFail ? `Correct: ${fa.originIp} is not authorized by ${spoofFrom}’s SPF record and nothing was signed, so DMARC has no aligned pass.` : `SPF actually passed in Exhibit A, for ${fa.relayDomain}.` },
    { id: 'd-align', text: `SPF and DKIM passed, but for ${fa.relayDomain}, not the From domain`, why: spfFail ? `Exhibit A shows spf=fail and dkim=none, so nothing passed at all.` : `Correct: both checks passed for ${fa.relayDomain}, which does not align with the visible From domain ${spoofFrom}.` },
    { id: 'd-norec', text: `${spoofFrom} has no DMARC record, so evaluation defaulted to fail`, why: `The result shows p=quarantine, so ${spoofFrom} does publish a DMARC policy.` },
    { id: 'd-spfok', text: 'SPF passing should be enough; the gateway made an evaluation error', why: 'SPF passing alone is not enough: DMARC also needs the SPF domain to align with the From domain.' },
  ];
  tasks.push(single({ ...tag, id: 'dmarc', exhibitRefs: ['A'], concept: 'email-auth', prompt: 'According to the Authentication-Results header in Exhibit A, why did DMARC fail?', options: dOpts, correct: spfFail ? 'd-spf' : 'd-align',
    reason: spfFail ? `The sending IP is not in ${spoofFrom}’s SPF record and there is no DKIM signature, so neither mechanism can produce an aligned pass. DMARC therefore fails.` : `DMARC needs SPF or DKIM to pass for a domain that aligns with the From header. Both passed for ${fa.relayDomain}, but the From address claims ${spoofFrom}, so there is no alignment.`,
    takeaway: 'DMARC = SPF or DKIM pass AND alignment with the visible From domain.',
    hints: spfFail ? ['Read the spf= and dkim= results in Authentication-Results.', 'DMARC needs at least one of SPF or DKIM to pass for the From domain.'] : ['Compare smtp.mailfrom and header.d with header.from.', 'A pass for a different domain does not satisfy DMARC.'],
    evidence: [ev('A', [arLine])], plausible: [spfFail ? 'd-align' : 'd-spfok'] }, o));

  // 3. who clicked (real users only)
  const opts3 = fa.rcpts.filter((x) => x.fate !== 'quarantined').map((x) => ({ id: `c-${x.user}`, text: x.user, why: x.fate === 'clicked' || x.fate === 'submitted' ? `Correct: ${x.user} requested the phishing URL from workstation ${x.ip}.` : x.fate === 'scanned' ? `The only request for ${x.user}’s link came from the gateway scanner (${fa.gwIp}, url-scanner), not from the user: a false positive.` : `No request to ${fa.phishDomain} carries ${x.user}’s token.` }));
  const clickers = fa.rcpts.filter((x) => x.fate === 'clicked' || x.fate === 'submitted');
  tasks.push(multi({ ...tag, id: 'clicked', exhibitRefs: ['B', 'C'], concept: 'phish-scope', prompt: `Which users clicked the phishing link themselves? Select ${clickers.length}.`, options: opts3, correct: clickers.map((x) => `c-${x.user}`),
    reason: `User clicks come from the user’s own workstation with a browser user agent. Requests from the gateway address with the url-scanner agent are automated link checks, not clicks.`,
    takeaway: 'Exclude security-scanner prefetches before counting clicks.',
    hints: [`Filter Exhibit C for ${fa.phishDomain}.`, 'Look at the source address and user agent of each request.'],
    evidence: [ev('C', cl((p) => p.url.includes(fa.phishDomain) && p.user !== '-'))], plausible: fa.rcpts.some((x) => x.fate === 'scanned') ? [`c-${fa.rcpts.find((x) => x.fate === 'scanned')!.user}`] : undefined }, o));

  // 4. password resets
  const subs = fa.rcpts.filter((x) => x.fate === 'submitted');
  tasks.push(multi({ ...tag, id: 'reset', exhibitRefs: ['B', 'C'], concept: 'phish-scope', prompt: `Which accounts must have their passwords reset and sessions revoked? Select ${subs.length}.`, options: opts3.map((x) => ({ ...x, id: x.id.replace(/^c-/, 'r-'), why: subs.some((s) => `c-${s.user}` === x.id) ? `Correct: ${x.text} sent a POST to the phishing form, so the password must be treated as stolen.` : fa.rcpts.find((y) => `c-${y.user}` === x.id)?.fate === 'clicked' ? `${x.text} opened the page but never posted the form, so no credentials were sent.` : `${x.text} never submitted anything to ${fa.phishDomain}.` })),
    correct: subs.map((x) => `r-${x.user}`),
    reason: `A POST to the phishing form means credentials were submitted. Users who only loaded the page did not send their password, so a reset is not required for them (though they should be warned).`,
    takeaway: 'Clicked is at risk; submitted credentials is compromised.',
    hints: ['Which HTTP method sends form data?', `Find the requests to ${fa.phishDomain}/reset/submit.`],
    evidence: [ev('C', cl((p) => p.method === 'POST'))], plausible: [`r-${fa.rcpts.find((x) => x.fate === 'clicked')!.user}`] }, o));

  // 5. classify recipients
  const choices = [{ id: 'k-q', text: 'Not delivered' }, { id: 'k-none', text: 'Delivered, no click' }, { id: 'k-click', text: 'Clicked, no credentials' }, { id: 'k-sub', text: 'Submitted credentials' }];
  const kOf: Record<Fate, string> = { quarantined: 'k-q', ignored: 'k-none', scanned: 'k-none', clicked: 'k-click', submitted: 'k-sub' };
  const rowRcpts = fa.rcpts.filter((x, i, arr) => arr.findIndex((y) => y.fate === x.fate) === i);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'classify', exhibitRefs: ['B', 'C'], concept: 'phish-scope', prompt: 'Classify each recipient using Exhibits B and C.', choices,
    rows: rowRcpts.map((x, i) => ({ id: `cr-${i}`, label: x.user, correct: kOf[x.fate], why: x.fate === 'quarantined' ? `${x.user}: the trace shows the message was quarantined.` : x.fate === 'ignored' ? `${x.user}: delivered, but no request to the phishing site.` : x.fate === 'scanned' ? `${x.user}: only the gateway scanner fetched the link, so the user did not click.` : x.fate === 'clicked' ? `${x.user}: a GET from the user’s workstation but no POST.` : `${x.user}: a GET then a POST to the form, credentials submitted.` })),
    reason: 'Scope comes from combining the delivery trace with the proxy evidence: delivered, clicked, and submitted are three different risk levels that need different responses.',
    takeaway: 'Received, clicked and submitted each call for a different response.',
    hints: ['Start with the delivery column in Exhibit B.', 'Then look for GET and POST requests per user in Exhibit C.'],
    // Every classified recipient's trace row (delivered or quarantined) and every request to the phishing site.
    evidence: [ev('B', fa.rcpts.flatMap((x, i) => (rowRcpts.includes(x) ? [i + 3] : []))), ev('C', cl((p) => p.url.includes(fa.phishDomain)))] }, o));

  // 6. response order (IR lifecycle rules)
  const acts = lifecycleOrder(['memory', 'block-ip', 'remove-persist', 'lessons'], { evidenceFirst: true });
  const text: Record<string, string> = {
    memory: 'Preserve the original message with full headers as evidence',
    'block-ip': `Block ${fa.phishDomain} at the proxy and purge the message from every mailbox`,
    'remove-persist': 'Reset passwords and revoke sessions for every account that submitted credentials',
    lessons: 'Run targeted awareness training and tune mail filters',
  };
  const stepWhy: Record<string, string> = {
    memory: 'Step 1: the purge in the containment step destroys the message, so preserve it first (IR-3).',
    'block-ip': 'Step 2: containment stops new clicks and submissions before anything else changes (IR-1).',
    'remove-persist': 'Step 3: with the campaign contained, the list of submitters is final; resetting their credentials removes the attacker’s access (eradication, after containment: IR-1).',
    lessons: 'Step 4: awareness training and filter tuning are post-incident activity (IR-6).',
  };
  tasks.push(ordering({ ...tag, id: 'order', exhibitRefs: ['B', 'C'], domain: 'Incident Response and Management', concept: 'ir-lifecycle', rules: ['IR-3', 'IR-1', 'IR-6'],
    prompt: 'Put the response steps in order. Preserve evidence a later step would destroy (IR-3), stop the campaign before removing the attacker’s access (IR-1), and finish with post-incident activity (IR-6).',
    items: acts.map((a) => ({ id: `s-${a}`, text: text[a], why: stepWhy[a] })),
    correctOrder: acts.map((a) => `s-${a}`),
    reason: 'Preserve the evidence before purging it, contain the campaign by blocking the site and purging the message so no one else submits, then remove the attacker’s access by resetting every stolen credential, and finish with lessons learned. In practice the block and the resets often run minutes apart; blocking first means no new submitter is missed.',
    takeaway: 'Evidence, containment, eradication, then post-incident improvements.',
    hints: ['What would be lost if you purged first?', 'Which step makes the list of affected accounts final?'],
    evidence: [ev('C', cl((p) => p.method === 'POST'))] }, o));

  const ph = r.phrase;
  return {
    templateId: 'phish-headers', title: ph.pick([`Reported phish: "${fa.lure}"`, 'Credential phishing campaign', 'User-reported suspicious email', 'Phishing triage and scoping']),
    intro: ph.pick(['Several staff reported the same suspicious email to the phishing mailbox.', 'The mail gateway flagged a campaign after it had already reached inboxes.', 'A user forwarded an email asking whether it was genuine; others received it too.', 'The SOC is scoping a phishing wave that started this morning.']),
    context: ph.pick([`${fa.org} uses a forward proxy that logs every web request with the user name.`, `${fa.org}'s mail gateway rewrites links and pre-scans them before delivery.`, `${fa.org} publishes a DMARC quarantine policy and is rolling out enforcement on its gateway, starting with a pilot group.`]),
    variant: fa.variant, artifacts: [A, B, C], tasks,
    walkthrough: [
      { text: `Read Exhibit A bottom-up: the line written by ${fa.mx} gives the origin ${fa.originIp}; the lines below it were written by the sender’s own servers.`, evidenceRefs: [ev('A', [mxLine])] },
      { text: spfFail ? 'Authentication-Results: SPF fails and nothing is signed, so DMARC fails.' : `Authentication-Results: SPF and DKIM pass for ${fa.relayDomain}, but the From domain is ${spoofFrom}: no alignment.`, evidenceRefs: [ev('A', [arLine])] },
      { text: fa.rcpts.some((x) => x.fate === 'scanned') ? `In Exhibit C, separate user clicks from gateway scanner fetches (${fa.gwIp}, url-scanner).` : 'In Exhibit C, find the requests for the phishing URL and who made them.', evidenceRefs: [ev('C', cl((p) => p.url.includes(fa.phishDomain)))] },
      { text: `POST requests mark credential submission: ${joinList(subs.map((x) => x.user))}.`, evidenceRefs: [ev('C', cl((p) => p.method === 'POST'))] },
      { text: 'Candidates lose points by trusting the bottom Received line or by counting scanner prefetches as clicks.' },
    ],
    meta: { falsePositives: fa.rcpts.filter((x) => x.fate === 'scanned').length, mixedFormat: fa.offset !== 0 },
    fingerprint: [`phish:${fa.variant}`, fa.phishDomain, fa.originIp, fa.rcpts[0].user],
  };
}

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const [A, B, C] = seg.artifacts;
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const auth = parseAuthResults(A.lines.find((l) => l.startsWith('Authentication-Results:'))!)!;
  const recv = A.lines.filter((l) => l.startsWith('Received:')).map((l) => /^Received: from \S+ \(.*\[(\S+)\]\) by (\S+)/.exec(l)!);
  // Own domain: the server that wrote Authentication-Results. The trustworthy origin is the first public address that
  // one of our own servers recorded (reading top-down, the first line written by us whose source is not private).
  const own = auth.server.split('.').slice(1).join('.');
  const firstExternal = recv.find((m) => m[2].endsWith(own) && !m[1].startsWith('10.') && !m[1].startsWith('192.168.') && !/^172\.(1[6-9]|2\d|3[01])\./.test(m[1]));
  const ot = t('origin');
  if (ot) keys.origin = { ids: ot.options.filter((o) => o.text === firstExternal?.[1]).map((o) => o.id) };
  if (dmarcPass(auth)) problems.push('auth results would pass DMARC');
  const dt2 = t('dmarc');
  if (dt2) {
    const sig = A.lines.find((l) => l.startsWith('DKIM-Signature:'));
    if (auth.dkim === 'pass' && (!sig || !sig.includes(`d=${auth.dkimDomain};`))) problems.push('dkim=pass without a matching DKIM-Signature');
    const bothPassedUnaligned = auth.spf === 'pass' && auth.dkim === 'pass' && !aligned(auth.mailfrom, auth.headerFrom) && !aligned(auth.dkimDomain ?? '', auth.headerFrom);
    const nothingPassed = auth.spf === 'fail' && auth.dkim === 'none';
    const want = bothPassedUnaligned ? /^SPF and DKIM passed, but for (\S+), not the From domain$/ : nothingPassed ? /^SPF failed for (\S+) and the message had no DKIM signature$/ : null;
    const hits = want ? dt2.options.filter((o) => { const m = want.exec(o.text); return !!m && (bothPassedUnaligned ? m[1] === auth.mailfrom : m[1] === auth.headerFrom); }) : [];
    if (hits.length !== 1) problems.push('dmarc: no single option states the failure reason');
    keys.dmarc = { ids: hits.map((o) => o.id) };
  }
  const rows = C.lines.map((l) => { const m = /^\S+ \S+ (\S+) (\S+) (GET|POST) (\S+) (\d+) (\d+) "(.*)"$/.exec(l)!; return { ip: m[1], user: m[2], method: m[3], url: m[4], ua: m[7] }; });
  const phishHost = /https:\/\/([^/]+)\/reset\?u=/.exec(C.lines.join('\n'))![1];
  const clicked = new Set(rows.filter((x) => x.url.includes(phishHost) && x.user !== '-' && x.method === 'GET').map((x) => x.user));
  const submitted = new Set(rows.filter((x) => x.url.includes(phishHost) && x.method === 'POST').map((x) => x.user));
  const ct = t('clicked'); if (ct) keys.clicked = { ids: ct.options.filter((o) => clicked.has(o.text)).map((o) => o.id) };
  const rt = t('reset'); if (rt) keys.reset = { ids: rt.options.filter((o) => submitted.has(o.text)).map((o) => o.id) };
  const quarantined = new Set(B.lines.slice(2).map(cells).filter((c) => c[1] === 'Quarantined').map((c) => c[0].split('@')[0]));
  const cls = t('classify');
  if (cls) {
    const label = (u: string) => (quarantined.has(u) ? 'Not delivered' : submitted.has(u) ? 'Submitted credentials' : clicked.has(u) ? 'Clicked, no credentials' : 'Delivered, no click');
    keys.classify = { rows: Object.fromEntries((cls.rows ?? []).map((row) => [row.id, choiceByLabel(cls, label(row.label)) ?? '?'])) };
  }
  const ord = t('order');
  if (ord) {
    // Read each step's wording as an IR action and order by the rule table; the purge destroys the message, so the
    // evidence step goes first (IR-3).
    const acts = ord.options.map((o) => ({ id: o.id, act: classifyAction(o.text) }));
    if (acts.some((a) => !a.act)) problems.push('order: a step reads as no known IR action');
    const purges = ord.options.some((o) => /\bpurge\b/i.test(o.text));
    const seq = lifecycleOrder(acts.map((a) => a.act as ActionId), { evidenceFirst: purges });
    keys.order = { ids: seq.map((a) => acts.find((x) => x.act === a)!.id) };
  }
  return { keys, problems };
}

export const headerScope: PbqTemplate<Facts> = {
  id: 'phish-headers', version: 8, topic: 'phishing', domain: 'Incident Response and Management', name: 'Header analysis and campaign scoping',
  concepts: ['received-chain', 'email-auth', 'phish-scope', 'ir-lifecycle'],
  variants: ['spf-fail', 'unaligned'], provides: ['phish-credentials', 'compromised-account'], accepts: [],
  drawFacts, build, solve,
};
