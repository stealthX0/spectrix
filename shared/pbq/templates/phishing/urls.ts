/**
 * Phishing 3: link analysis. Reported links use typosquatting, combosquatting, a subdomain trick, punycode, an open
 * redirect or a shortener; approved vendor links that look similar (SSO, a click tracker, a CDN with the company name)
 * are the false-positive pool. Find the registered domain, the display/target mismatch, and handle URLs safely.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { EXT_DOMAINS, ORGS } from '../../engines/pools';
import type { Streams } from '../../rng';
import { table } from '../../text';
import { choiceByLabel } from '../../solverView';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView } from '../../types';
import { ev, multi, rowsTask, single } from '../helpers';

type Tech = 'typo' | 'combo' | 'subdomain' | 'puny' | 'redirect' | 'short';
const TECH_TEXT: Record<Tech, string> = { typo: 'Typosquatting', combo: 'Combosquatting (brand plus a word)', subdomain: 'Brand used as a subdomain of another domain', puny: 'Punycode look-alike', redirect: 'Open redirect on a trusted site', short: 'URL shortener hiding the target' };
type Decoy = 'sso' | 'tracker' | 'cdn';

interface Facts { org: string; domain: string; base: string; techs: Tech[]; decoys: Decoy[]; ext: string[]; mismatch: number; code: string; level: Level }

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const [org, , domain] = core ? [core.org, '', core.domain] : f.pick(ORGS);
  const techs: Tech[] = ['subdomain', ...f.sample<Tech>(['typo', 'combo', 'puny', 'redirect', 'short'], level === 1 ? 1 : 2)];
  return { org, domain, base: domain.split('.')[0], techs, decoys: f.sample<Decoy>(['sso', 'tracker', 'cdn'], Math.max(1, f.int(k.falsePositives[0], k.falsePositives[1]))), ext: f.sample(EXT_DOMAINS, 3), mismatch: f.int(0, techs.length - 1), code: `${f.pick(['a8', 'Kd', 'x2', 'Pq'])}${f.int(100, 999)}`, level };
}

function typo(base: string): string {
  const swaps: [RegExp, string][] = [[/i/, 'l'], [/o/, '0'], [/m/, 'rn'], [/l/, '1'], [/e/, '3'], [/a/, '4']];
  for (const [re, to] of swaps) if (re.test(base)) return base.replace(re, to);
  return `${base}s`;
}

interface Link { id: string; text: string; href: string; kind: Tech | Decoy | 'plain'; reg: string }

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const make = (k: Tech | Decoy | 'plain'): { href: string; reg: string } => {
    switch (k) {
      case 'plain': return { href: `https://www.${fa.domain}/news`, reg: fa.domain };
      case 'typo': { const d = `${typo(fa.base)}.example`; return { href: `https://${d}/login`, reg: d }; }
      case 'combo': { const d = `${fa.base}-support.test`; return { href: `https://${d}/reset`, reg: d }; }
      case 'subdomain': return { href: `https://${fa.domain}.${fa.ext[0]}/sso`, reg: fa.ext[0] };
      case 'puny': { const d = `xn--${fa.base.slice(1)}-${n.pick(['7ob', 'qva', 'k2b'])}.test`; return { href: `https://${d}/`, reg: d }; }
      case 'redirect': return { href: `https://www.example.com/out?url=https://${fa.ext[1]}/login`, reg: fa.ext[1] };
      case 'short': return { href: `https://s.shortlink.test/${fa.code}`, reg: 'shortlink.test' };
      case 'sso': return { href: `https://sso.${fa.domain}/login`, reg: fa.domain };
      // Its own campaign token (sharing the shortener's code would tie the two links together).
      case 'tracker': return { href: `https://click.mailvendor.test/r/c${fa.code.split('').reverse().join('').replace(/x/g, '')}7`, reg: 'mailvendor.test' };
      case 'cdn': return { href: `https://${fa.base}.cdnvendor.test/assets/logo.png`, reg: 'cdnvendor.test' };
    }
  };
  const texts = ['Reset your password', 'View the shared file', 'Confirm your details', 'Open the secure portal', 'Track your delivery'];
  const kinds: (Tech | Decoy | 'plain')[] = [...fa.techs, ...fa.decoys, 'plain'];
  // make() draws the punycode suffix from the noise stream, so call it once per link: the exhibit and every explanation
  // must quote the same host.
  const links: Link[] = o.shuffle(kinds).map((k, i) => ({ id: `L-${i + 1}`, text: '', kind: k, ...make(k) }));
  const regOf = (k: Tech | Decoy) => links.find((l) => l.kind === k)!.reg;
  const mis = links.find((l) => l.kind === fa.techs[fa.mismatch])!;
  links.forEach((l) => { l.text = l === mis ? `https://sso.${fa.domain}/login` : l.kind === 'cdn' ? '(company logo image)' : l.kind === 'tracker' ? 'Read our newsletter' : l.kind === 'sso' ? 'Sign in to the portal' : l.kind === 'plain' ? l.href : n.pick(texts); });
  const plainLink = links.find((l) => l.kind === 'plain')!;
  const techLower = (k: Tech) => (/^[A-Z]{2}/.test(TECH_TEXT[k]) ? TECH_TEXT[k] : TECH_TEXT[k].charAt(0).toLowerCase() + TECH_TEXT[k].slice(1));
  const defang = (u: string) => u.replace(/^https/, 'hxxps').replace(/\.(test|example|invalid|com|net|org)\b/g, '[.]$1');
  const sub = links.find((l) => l.kind === 'subdomain')!;
  // The reporting tool defanged some links (alternate rows). The subdomain link, whose registered domain a task asks
  // for, is left live so its host reads the same everywhere.
  const shownHref = (l: Link, i: number) => (level === 3 && i % 2 === 1 && l !== sub ? defang(l.href) : l.href);
  const A = { id: 'A', kind: 'table' as const, title: level === 3 ? 'Links from reported messages (some already defanged by the reporting tool)' : 'Links from reported messages', source: 'Phishing report mailbox', ordered: false,
    lines: table(['Link', 'Display text', 'Target URL'], links.map((l, i) => [l.id, l.text, shownHref(l, i)])) };
  const B = { id: 'B', kind: 'table' as const, title: 'Approved domains', source: 'Mail and web security allow list', ordered: false, lines: table(['Domain', 'Owner / use'], [
    [fa.domain, `${fa.org} (all subdomains, including sso)`],
    ['mailvendor.test', 'Newsletter platform click tracking'],
    ['cdnvendor.test', 'Content delivery network for our web assets'],
    ['example.com', 'Partner site (does not vouch for redirect targets)'],
  ]) };
  const aL = (pred: (l: Link) => boolean) => links.flatMap((l, i) => (pred(l) ? [i + 3] : []));
  const tag = { topic: 'phishing' as const };
  const tasks = [];
  const bad = links.filter((l) => fa.techs.includes(l.kind as Tech));
  const good = links.filter((l) => fa.decoys.includes(l.kind as Decoy));

  tasks.push(multi({ ...tag, id: 'malicious', exhibitRefs: ['A', 'B'], concept: 'url-analysis', prompt: `Which links lead somewhere other than an approved domain? Select ${bad.length}.`,
    options: links.map((l) => ({ id: `m-${l.id}`, text: l.id, why: bad.includes(l) ? `Correct: ${l.id} really goes to ${l.reg}, which is not approved (${techLower(l.kind as Tech)}).` : `${l.id} goes to ${l.reg}, which Exhibit B approves.` })),
    correct: bad.map((l) => `m-${l.id}`),
    reason: 'Read each URL right to left to find the registered domain, then check it against the allow list. Brand names in a subdomain, extra words or swapped characters do not make a domain the company’s.',
    takeaway: 'The registered domain decides who controls a link.',
    hints: ['Find the last two labels of each host name.', 'For redirects, look at the url= parameter.'],
    evidence: [ev('A', aL((l) => bad.includes(l)))], plausible: good.filter((l) => l.kind === 'cdn' || l.kind === 'sso').map((l) => `m-${l.id}`).slice(0, 1) }, o));

  tasks.push(rowsTask('dropdown', { ...tag, id: 'technique', exhibitRefs: ['A'], concept: 'url-analysis', prompt: 'Name the technique each malicious link uses.', choices: (Object.keys(TECH_TEXT) as Tech[]).map((t) => ({ id: `t-${t}`, text: TECH_TEXT[t] })),
    rows: bad.map((l) => ({ id: `r-${l.id}`, label: l.id, correct: `t-${l.kind}`, why: `${l.id} (${l.reg}): ${techLower(l.kind as Tech)}.` })),
    reason: 'Typosquats swap characters, combosquats add words, subdomain tricks put the brand on the left of someone else’s domain, punycode uses look-alike Unicode, redirects borrow a trusted site, and shorteners hide the target.',
    takeaway: 'Name the trick to explain it to users and to block it.',
    hints: ['Compare each host with the real company domain character by character.', 'Look for xn--, url= and very short paths.'],
    evidence: [ev('A', aL((l) => bad.includes(l)))], plausible: ['t-typo'] }, o));

  const subHost = sub.href.replace('https://', '').split('/')[0];
  const otherReg = links.find((l) => l !== sub && l.reg !== fa.domain && l.reg !== fa.ext[0])!.reg;
  tasks.push(single({ ...tag, id: 'registered', exhibitRefs: ['A'], concept: 'url-analysis', prompt: `Which registered domain actually controls ${sub.id}?`,
    options: [
      { id: 'g-reg', text: fa.ext[0], why: `Correct: the host ends in ${fa.ext[0]}; everything to its left, including ${fa.domain}, is just a subdomain its owner chose.` },
      { id: 'g-org', text: fa.domain, why: `${fa.domain} appears at the start of the host, but only as a label under someone else’s domain.` },
      { id: 'g-other', text: otherReg, why: `${otherReg} is the registered domain of a different link in Exhibit A, not of ${sub.id}.` },
      { id: 'g-host', text: subHost, why: `${subHost} is the full host name; its owner can create any number of names like it under the registered domain ${fa.ext[0]}.` },
    ], correct: 'g-reg',
    reason: `Domain names are read right to left. In ${subHost}, the registered domain is ${fa.ext[0]}; the brand on the left is decoration.`,
    takeaway: 'Read host names right to left.',
    hints: ['Which part of the host would someone have to register?', 'Ignore everything left of the last two labels.'],
    evidence: [ev('A', aL((l) => l === sub))], plausible: ['g-org'] }, o));

  // The plain company link shows its own URL as text, so spotting "a URL in the text" is not enough: compare it.
  const misOpts = [mis, plainLink, ...links.filter((l) => l !== mis && l !== plainLink).slice(0, 2)];
  tasks.push(single({ ...tag, id: 'mismatch', exhibitRefs: ['A'], concept: 'url-analysis', prompt: 'Which link shows one address in its text but goes to another?',
    options: misOpts.map((l) => ({ id: `x-${l.id}`, text: l.id, why: l === mis ? `Correct: the text shows the company SSO address, but the target is ${l.reg}.` : l === plainLink ? `${l.id}’s display text is a URL, but it is the same address as the target, so nothing is hidden.` : `${l.id}’s display text is a phrase, not an address, so there is nothing to contradict.` })),
    correct: `x-${mis.id}`,
    reason: 'Display text can say anything. When it shows a URL, compare it with the real target; a mismatch is a strong phishing sign.',
    takeaway: 'Hover: the display text is not the destination.',
    hints: ['Which display texts are themselves URLs?', 'Does each one match its target?'],
    evidence: [ev('A', aL((l) => l === mis))], plausible: [`x-${plainLink.id}`] }, o));

  const allD: Decoy[] = ['sso', 'tracker', 'cdn'];
  const dText: Record<Decoy, string> = { sso: `Sign-in link that goes to sso.${fa.domain}`, tracker: 'Newsletter click-tracking link', cdn: `Logo image from ${fa.base}.cdnvendor.test` };
  tasks.push(multi({ ...tag, id: 'benign', exhibitRefs: ['A', 'B'], concept: 'false-positive-triage', prompt: `A look-alike rule also flagged links that use approved domains. Which flagged links are legitimate? Select ${fa.decoys.length}.`,
    options: [
      ...fa.decoys.map((d) => ({ id: `b-${d}`, text: dText[d], why: `Correct: it resolves under ${regOf(d)}, which Exhibit B approves.` })),
      { id: 'b-sub', text: `Link to ${subHost}`, why: `The registered domain is ${fa.ext[0]}, not ${fa.domain}.` },
      // Fill with other look-alike links that ARE in Exhibit A (not redirects: their host is the approved partner, so
      // "Link to <host>" would misdescribe where they lead), then with vendor links that are not in Exhibit A.
      ...[
        ...bad.filter((l) => l !== sub && l.kind !== 'redirect').map((l) => { const h = l.href.replace('https://', '').split('/')[0]; return { id: `b-${l.id}`, text: `Link to ${h}`, why: `The registered domain is ${l.reg}, which is not in Exhibit B.` }; }),
        ...allD.filter((d) => !fa.decoys.includes(d)).map((d) => ({ id: `b-${d}`, text: dText[d], why: `Exhibit A contains no “${dText[d].charAt(0).toLowerCase()}${dText[d].slice(1)}”.` })),
      ].slice(0, 3 - fa.decoys.length),
    ], correct: fa.decoys.map((d) => `b-${d}`),
    reason: 'A company name in a vendor’s host name, a tracking redirect or a real company subdomain can all trip look-alike rules. The registered domain and the allow list settle it.',
    takeaway: 'Check the registered domain against the allow list before blocking.',
    hints: ['Find each link’s registered domain.', 'Is that domain in Exhibit B?'],
    evidence: [ev('A', aL((l) => good.includes(l)))], plausible: ['b-sub'] }, o));

  tasks.push(single({ ...tag, id: 'handle', exhibitRefs: ['A'], concept: 'url-analysis', prompt: 'How should you share and check a suspicious link?',
    options: [
      { id: 'h-defang', text: 'Defang it, then check it in a URL sandbox', why: 'Correct: defanging (hxxps, [.]) stops accidental clicks, and a sandbox visits the page safely.' },
      { id: 'h-phone', text: 'Open it on a personal phone to see what loads', why: 'Phones get phished too, and personal devices are outside your controls.' },
      { id: 'h-chat', text: 'Paste the live link into the team chat', why: 'Live links in chat invite accidental clicks and previews.' },
      { id: 'h-private', text: 'Open it in a private browser window', why: 'Private browsing does not isolate the device from the page.' },
    ], correct: 'h-defang',
    reason: 'Defanged URLs can be shared without becoming clickable, and an isolated URL sandbox renders the page without exposing a workstation.',
    takeaway: 'Defang to share, sandbox to visit.',
    hints: ['Which option prevents accidental clicks?', 'Which option keeps your device away from the page?'],
    evidence: [ev('A', aL((l) => bad.includes(l)))], plausible: ['h-private'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'phish-url', title: ph.pick(['Suspicious link analysis', 'Look-alike domains in reported mail', 'Where do these links really go?', 'URL triage from the report button']),
    intro: ph.pick(['Users reported several messages with links this morning.', 'A look-alike domain rule fired on links in inbound mail.', 'The awareness team wants examples of today’s phishing links.', 'A user entered a password on a page that looked like the company sign-in.']),
    context: ph.pick([`${fa.org} uses ${fa.domain} for all its own sites, including single sign-on.`, `${fa.org} sends newsletters through a vendor that tracks clicks.`, `${fa.org} hosts web images on a content delivery network.`]),
    variant: `tech-${fa.techs.join('-')}`, artifacts: [A, B], tasks,
    walkthrough: [
      { text: 'Find each link’s registered domain by reading the host right to left (and the url= parameter for redirects).', evidenceRefs: [ev('A', aL(() => true))] },
      { text: 'Compare it with the allow list in Exhibit B.' },
      { text: `${sub.id} is ${fa.ext[0]}, not ${fa.domain}.`, evidenceRefs: [ev('A', aL((l) => l === sub))] },
      { text: 'Candidates lose points by blocking approved vendor links that carry the company name, or by trusting a brand name in a subdomain.' },
    ],
    meta: { falsePositives: fa.decoys.length, mixedFormat: level === 3 },
    fingerprint: ['phish-url', fa.domain, fa.techs.join(','), fa.ext[0]],
  };
}

const live = (u: string) => u.replace(/^hxxp/, 'http').replace(/\[\.\]/g, '.');
const hostOf = (href: string) => /^https?:\/\/([^/?]+)/.exec(live(href))?.[1] ?? '';

/** Registered domain (last two labels) of the link's real destination: the url= target for a redirect. */
function registered(href: string): string {
  const u = live(href);
  const red = /[?&]url=https?:\/\/([^/]+)/.exec(u);
  const host = red ? red[1] : hostOf(u);
  return host.split('.').slice(-2).join('.');
}

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const [A, B] = seg.artifacts;
  const links = A.lines.slice(2).map(cells).map((c) => ({ id: c[0], text: c[1], href: c[2], reg: registered(c[2]) }));
  const approved = B.lines.slice(2).map(cells);
  // The partner row says it does not vouch for redirect targets, so a redirect is judged by its url= target.
  const ok = (reg: string) => approved.some((c) => c[0] === reg);
  const company = approved[0][0];
  const brand = company.split('.')[0];
  const bad = links.filter((l) => !ok(l.reg));
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  // Technique from the URL's shape, read the way an analyst would.
  const kindOf = (href: string): Tech => {
    const u = live(href); const host = hostOf(u); const reg = registered(u);
    if (/[?&]url=/.test(u)) return 'redirect';
    if (/^xn--/.test(host)) return 'puny';
    if (/^https:\/\/s\.[^/]+\/\w+$/.test(u)) return 'short';
    if (host !== reg && host.startsWith(`${company}.`)) return 'subdomain';
    if (reg.startsWith(`${brand}-`)) return 'combo';
    return 'typo';
  };
  const ma = t('malicious'); if (ma) keys.malicious = { ids: ma.options.filter((op) => bad.some((l) => l.id === op.text)).map((op) => op.id) };
  const te = t('technique');
  if (te) keys.technique = { rows: Object.fromEntries((te.rows ?? []).map((row) => [row.id, choiceByLabel(te, TECH_TEXT[kindOf(links.find((l) => l.id === row.label)!.href)]) ?? '?'])) };
  const rg = t('registered');
  if (rg) { const id = /controls (L-\d+)/.exec(rg.prompt)![1]; keys.registered = { ids: rg.options.filter((op) => op.text === links.find((l) => l.id === id)!.reg).map((op) => op.id) }; }
  const mi = t('mismatch');
  if (mi) keys.mismatch = { ids: mi.options.filter((op) => { const l = links.find((x) => x.id === op.text)!; return /^https?:\/\//.test(l.text) && registered(l.text) !== l.reg; }).map((op) => op.id) };
  const be = t('benign');
  if (be) keys.benign = { ids: be.options.filter((op) => {
    const host = /^Sign-in link that goes to (\S+)$/.exec(op.text)?.[1] ?? /^Link to (\S+)$/.exec(op.text)?.[1] ?? /from (\S+)$/.exec(op.text)?.[1];
    const l = host ? links.find((x) => hostOf(x.href) === host) : /click-tracking/.test(op.text) ? links.find((x) => x.text === 'Read our newsletter') : undefined;
    return !!l && ok(l.reg);
  }).map((op) => op.id) };
  const ha = t('handle'); if (ha) keys.handle = { ids: ha.options.filter((op) => /^Defang\b.*sandbox/.test(op.text)).map((op) => op.id) };
  return { keys, problems };
}

export const urls: PbqTemplate<Facts> = {
  id: 'phish-url', version: 7, topic: 'phishing', domain: 'Incident Response and Management', name: 'Look-alike links and URL analysis',
  concepts: ['url-analysis', 'false-positive-triage'],
  variants: ['tech-subdomain-<one or two of typo, combo, puny, redirect, short>'], provides: [], accepts: [],
  drawFacts, build, solve,
};
