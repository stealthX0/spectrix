/**
 * Sender identity analysis (no network): is the sender dressed up as someone it is not?
 * Reuses the brand table and look-alike detection of the URL heuristics so a domain is judged the same way everywhere.
 */
import { BRANDS, analyzeUrlHeuristics, deLeet, foldConfusables, isOfficial, levenshtein, parseTargetUrl } from '../url';
import { isFreeMail, registrableOf, sameOrg } from './domains';
import { makeFinding } from './findings';
import type { Finding, Severity } from './types';

export interface IdentityInput {
  fromDomain: string | null;
  display: string | null;
  /** The organisation the analyst says the message claims to be from (domain / website). */
  claimedDomain: string | null;
  /** Local part of the From address (before the @), as written. */
  local?: string | null;
  subject?: string | null;
  /** Domains of the To recipients: an address that wears the recipient's own organisation name is a strong tell. */
  recipientDomains?: string[];
}

const compactName = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, '');

/**
 * An organisation name carried in the address itself, at a domain that is not that organisation's:
 * "Acme-corp.Acme-corp.Acme-corp.x7Qz@unrelated.example". Repeating the name pushes the real domain out of view in narrow
 * mail clients and phone notifications, and it needs no brand list: the name is whatever the sender chose to repeat, or the
 * recipient's own organisation.
 */
function localPartImpersonation(i: IdentityInput, domain: string, reg: string): { name: string; repeats: number; tells: string[]; recipient: boolean } | null {
  const local = i.local?.trim();
  if (!local) return null;
  const segments = local.split(/[.+_]+/).filter(Boolean);
  const own = compactName(reg.split('.')[0]);
  const ownHost = compactName(domain);
  // A name is a segment with at least 4 letters or digits and one letter, that is not part of the sender's own domain.
  const isName = (c: string) => c.length >= 4 && /[a-z]/.test(c) && !own.includes(c) && !c.includes(own) && !ownHost.includes(c);
  const counts = new Map<string, { text: string; n: number }>();
  for (const seg of segments) {
    const c = compactName(seg);
    if (!isName(c)) continue;
    const cur = counts.get(c);
    if (cur) cur.n++; else counts.set(c, { text: seg, n: 1 });
  }
  if (!counts.size) return null;
  const recipientLabels = (i.recipientDomains ?? [])
    .map((d) => registrableOf(d))
    .filter((r): r is string => !!r && !isFreeMail(r) && !sameOrg(r, domain))
    .map((r) => compactName(r.split('.')[0]))
    .filter((l) => l.length >= 4);
  const matchesRecipient = (c: string) => recipientLabels.some((l) => l === c || (c.length >= 6 && levenshtein(l, c) <= 1));
  const subject = compactName(i.subject ?? '');
  const display = compactName(i.display ?? '');
  let best: { name: string; repeats: number; tells: string[]; recipient: boolean } | null = null;
  for (const [c, { text, n }] of counts) {
    const recipient = matchesRecipient(c);
    const repeated = n >= 3 || (n >= 2 && local.length >= 30);
    if (!recipient && !repeated) continue;
    const tells: string[] = [];
    if (repeated) tells.push(`repeated ${n} times in the address`);
    if (recipient) tells.push("it is the recipient's own organisation");
    if (c.length >= 5 && subject.includes(c)) tells.push('the subject names it too');
    if (c.length >= 5 && display.includes(c)) tells.push('the display name uses it too');
    if (!best || tells.length > best.tells.length) best = { name: text, repeats: n, tells, recipient };
  }
  return best;
}

const ROLE = /\b(ceo|cfo|coo|cto|chief|director|president|vice president|managing partner|human resources|hr (?:team|department|dept)|payroll|accounts (?:payable|receivable)|finance (?:team|department)|it (?:support|help ?desk|service ?desk|admin(?:istrator)?)|help ?desk|service ?desk|security team|system administrator|mail ?(?:admin|administrator|team))\b/i;

const sevMap = (s: string): Severity => (s === 'critical' || s === 'high' || s === 'medium' || s === 'low' ? (s as Severity) : 'info');

export function analyzeIdentity(i: IdentityInput): Finding[] {
  const out: Finding[] = [];
  type Init = Omit<Parameters<typeof makeFinding>[0], 'dimension'>;
  const F = (f: Init) => out.push(makeFinding({ source: 'identity-analysis', exactness: 'exact', trust: 'derived', reliability: 'medium', ...f, dimension: 'content' }));
  const domain = i.fromDomain;
  if (!domain) return out;
  const reg = registrableOf(domain);
  const free = isFreeMail(domain);
  const ind = { type: 'domain' as const, value: domain };

  /* 1. the sender domain itself: brand misuse, look-alikes, homographs, credential words */
  if (!free) {
    const p = parseTargetUrl(`https://${domain}/`);
    if (p.ok) {
      for (const s of analyzeUrlHeuristics(p.value)) {
        if (s.id.startsWith('brand-') || s.id.startsWith('squat-') || s.id.startsWith('typo-')) {
          const look = s.id.startsWith('squat-') || s.id.startsWith('typo-');
          F({ id: look ? 'sender_domain_lookalike' : 'sender_domain_brand_misuse', severity: sevMap(s.severity), title: `Sender domain: ${s.title}`, detail: s.detail ?? s.title, indicator: ind });
        } else if (s.id === 'homograph-mixed' || s.id === 'homograph-skeleton') {
          F({ id: 'sender_domain_homograph', severity: 'high', title: `Sender domain: ${s.title}`, detail: s.detail ?? s.title, indicator: ind, reliability: 'high' });
        } else if (s.id === 'cred-host') {
          F({ id: 'sender_domain_credential_words', severity: 'medium', title: 'Sender domain is packed with account / security words', detail: s.detail ?? s.title, indicator: ind });
        } else if (s.id === 'tld') {
          F({ id: 'sender_domain_risky_tld', severity: 'low', title: s.title, detail: s.detail ?? s.title, indicator: ind });
        }
      }
    }
  }

  /* 2. display name pretends to be a known brand. The name is folded to the Latin letters it looks like first, so
        Cyrillic, Greek or "styled" mathematical letters cannot hide the brand (26 Nov review, F-08). */
  const shown = i.display ?? '';
  const folded = foldConfusables(shown);
  const wordsOf = (s: string) => new Set(s.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean));
  const compactOf = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, '');
  const words = wordsOf(folded);
  const compact = compactOf(folded);
  if (i.display && reg) {
    const brand = Object.keys(BRANDS).find((b) => (words.has(b) || (b.length >= 6 && compact.includes(b))) && !isOfficial(b, domain, reg));
    if (brand) {
      const plainWords = wordsOf(shown);
      const disguised = !(plainWords.has(brand) || (brand.length >= 6 && compactOf(shown).includes(brand)));
      F({
        id: 'display_name_brand_spoof', severity: free || disguised ? 'high' : 'medium',
        title: disguised ? `Display name imitates "${brand}" with look-alike characters from other alphabets` : `Display name uses the "${brand}" brand but the sender is not ${brand}`,
        detail: `The visible sender name suggests ${brand}, yet the address is at ${domain}, which is not one of that brand's domains.${disguised ? ' Some letters are Cyrillic, Greek or styled look-alikes, which only someone dodging brand filters would use.' : ''}${free ? ' It is a consumer mailbox provider, which a real company would not use.' : ''}`,
        evidence: [`Display name: ${i.display}`, ...(disguised ? [`Reads as: ${folded}`] : []), `Sender domain: ${domain}`], indicator: ind, reliability: 'high',
      });
    }
    if (free && ROLE.test(i.display)) {
      F({ id: 'role_impersonation_freemail', severity: 'medium', title: 'Display name suggests an executive or internal team, sent from a consumer mailbox', detail: 'Business-email-compromise messages often use a manager, finance or IT title in the display name with a free mailbox. Verify through another channel before acting.', evidence: [`Display name: ${i.display}`, `Sender domain: ${domain}`], indicator: ind });
    }
  }

  /* 3. the sender domain resembles the organisation the message claims to be */
  if (i.claimedDomain && reg && !sameOrg(i.claimedDomain, domain)) {
    const cReg = registrableOf(i.claimedDomain);
    const cl = cReg?.split('.')[0] ?? '';
    const fl = reg.split('.')[0];
    const flc = fl.replace(/-/g, '');
    const near = cl.length >= 4 && (flc.includes(cl) || deLeet(flc) === cl || levenshtein(flc, cl) <= (cl.length >= 10 ? 2 : 1));
    if (near) {
      F({ id: 'sender_domain_lookalikes_claimed_org', severity: 'high', title: 'Sender domain imitates the organisation it claims to be', detail: `${domain} is built from, or one edit away from, "${cl}" (${cReg}), the organisation this message claims to come from, but it is a different domain.`, evidence: [`Claimed: ${i.claimedDomain}`, `Sender domain: ${domain}`], indicator: ind, reliability: 'high' });
    }
  }

  /* 4. the address itself wears another organisation's name (no brand list needed) */
  if (reg) {
    const hit = localPartImpersonation(i, domain, reg);
    if (hit) {
      const strong = hit.recipient || hit.tells.length >= 2;
      F({
        id: 'sender_address_names_other_org', severity: strong ? 'high' : 'medium', reliability: strong ? 'high' : 'medium',
        title: `Sender address poses as "${hit.name}" but is sent from ${domain}`,
        detail: `The part of the address before the @ is "${hit.name}" (${hit.tells.join('; ')}), yet the mail comes from ${domain}, which is not that organisation.${hit.repeats >= 2 ? ' Repeating a name in the address pushes the real domain out of view in narrow mail clients and phone notifications, so the reader sees only the name.' : ''} Genuine organisations send from their own domain.`,
        evidence: [`From address: ${i.local}@${domain}`, ...(i.subject && hit.tells.includes('the subject names it too') ? [`Subject: ${i.subject.slice(0, 120)}`] : [])],
        indicator: ind,
      });
    }
  }
  return out;
}
