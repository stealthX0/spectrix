/**
 * Microsoft 365 message-header decoder (pure: no DOM, no network, no clock).
 *
 * Explains, in plain English, the fields Exchange Online Protection and Defender for Office 365 stamp on a message:
 * X-Forefront-Antispam-Report, X-Microsoft-Antispam, X-Microsoft-Antispam-Mailbox-Delivery, the compauth / DMARC action
 * parts of Authentication-Results, ARC-Seal / ARC-Authentication-Results and the X-MS-Exchange-* organisation fields.
 * shared/phishing/forensics.ts already turns these into findings; this module only explains each value, so an analyst can
 * read a header without the documentation open.
 *
 * Code meanings follow Microsoft's "Anti-spam message headers in Microsoft 365" and "Email authentication in Microsoft
 * 365" documentation. An unknown code is shown as unknown, never left blank and never guessed.
 */
import { MAX_HEADER_BYTES, parseAuthResults, parseHeaderBlock } from '../headers';

export type FieldRisk = 'none' | 'low' | 'medium' | 'high';
export interface DecodedField {
  header: string; key: string; value: string; meaning: string; risk: FieldRisk;
  /**
   * Set when the field is not your tenant's own verdict and must not be trusted: an `-Untrusted` copy (stamped by another
   * Microsoft 365 tenant), or a lower copy of a header your tenant adds once at the top (a sender can plant fake ones).
   */
  untrusted?: string;
}

const UNTRUSTED_TENANT = 'Stamped by another organisation’s Microsoft 365 tenant before the message reached yours (Exchange renames those headers “-Untrusted”): not your tenant’s verdict.';
const LOWER_COPY = 'A lower copy of a header your tenant adds once, at the top: only the topmost copy is your tenant’s; lower ones were added earlier on the path and can be forged by the sender.';
/** Headers the receiving tenant stamps once at the top of the message: any further copy below it came from earlier hops. */
const ONCE_AT_TOP = new Set(['x-forefront-antispam-report', 'x-microsoft-antispam', 'x-microsoft-antispam-mailbox-delivery', 'authentication-results']);

const UNKNOWN = 'Unknown code: not in Microsoft’s documented list';

/** SFV: the spam-filtering verdict. */
export const SFV: Record<string, { meaning: string; risk: FieldRisk }> = {
  NSPM: { meaning: 'Not spam: spam filtering marked the message clean', risk: 'none' },
  SPM: { meaning: 'Spam: spam filtering marked the message as spam', risk: 'medium' },
  BLK: { meaning: 'Blocked: the sender is on the recipient’s Blocked Senders list, so filtering was skipped and the message blocked', risk: 'medium' },
  SFE: { meaning: 'Skipped filtering: the sender is on the recipient’s Safe Senders list', risk: 'low' },
  SKA: { meaning: 'Skipped filtering: the sender is on an allowed senders or domains list in an anti-spam policy', risk: 'low' },
  SKB: { meaning: 'Marked spam: the sender is on a blocked senders or domains list in an anti-spam policy', risk: 'medium' },
  SKI: { meaning: 'Skipped filtering for another reason, for example mail inside the organisation', risk: 'low' },
  SKN: { meaning: 'Marked non-spam before filtering, for example by a mail flow rule that sets SCL -1', risk: 'low' },
  SKQ: { meaning: 'Released from quarantine and delivered to the recipient', risk: 'medium' },
  SKS: { meaning: 'Marked spam before filtering, for example by a mail flow rule', risk: 'medium' },
};

/** CAT: the protection policy category that applied. */
export const CAT: Record<string, { meaning: string; risk: FieldRisk }> = {
  NONE: { meaning: 'No category: no protection policy flagged the message', risk: 'none' },
  AMP: { meaning: 'Anti-malware policy', risk: 'high' },
  BIMP: { meaning: 'Brand impersonation', risk: 'high' },
  BULK: { meaning: 'Bulk mail', risk: 'low' },
  DIMP: { meaning: 'Domain impersonation (Defender anti-phishing)', risk: 'high' },
  FTBP: { meaning: 'Anti-malware common attachments filter (blocked file type)', risk: 'high' },
  GIMP: { meaning: 'Mailbox-intelligence impersonation', risk: 'high' },
  HPHSH: { meaning: 'High-confidence phishing', risk: 'high' },
  HPHISH: { meaning: 'High-confidence phishing', risk: 'high' },
  HSPM: { meaning: 'High-confidence spam', risk: 'medium' },
  INTOS: { meaning: 'Intra-organisation phishing', risk: 'high' },
  MALW: { meaning: 'Malware', risk: 'high' },
  OSPM: { meaning: 'Outbound spam', risk: 'medium' },
  PHSH: { meaning: 'Phishing', risk: 'high' },
  SAP: { meaning: 'Safe Attachments (Defender) found malware', risk: 'high' },
  SPM: { meaning: 'Spam', risk: 'medium' },
  SPOOF: { meaning: 'Spoofing: the sender failed spoof intelligence / composite authentication', risk: 'high' },
  UIMP: { meaning: 'User impersonation (Defender anti-phishing)', risk: 'high' },
};

export const DIR: Record<string, string> = { INB: 'Inbound: from the internet to the organisation', OUT: 'Outbound: from the organisation to the internet', INT: 'Internal: between mailboxes of the organisation' };
export const IPV: Record<string, { meaning: string; risk: FieldRisk }> = {
  CAL: { meaning: 'The connecting IP is on the connection filter’s IP Allow List: spam filtering was skipped', risk: 'low' },
  NLI: { meaning: 'The connecting IP is not on any IP reputation list', risk: 'none' },
};
/** SFTY: the safety tip Microsoft showed. */
export const SFTY: Record<string, string> = {
  '9.19': 'Domain impersonation safety tip shown',
  '9.20': 'User impersonation safety tip shown',
  '9.25': 'First-contact safety tip shown: the recipient has not had mail from this sender before',
};

export function sclMeaning(scl: number): { meaning: string; risk: FieldRisk } {
  if (scl === -1) return { meaning: 'Skipped spam filtering (safe sender, internal mail or an allow rule): delivered to the Inbox', risk: 'low' };
  if (scl === 0 || scl === 1) return { meaning: 'Not spam: delivered to the Inbox', risk: 'none' };
  if (scl >= 2 && scl <= 4) return { meaning: 'Not used by Microsoft (treated as not spam)', risk: 'none' };
  if (scl === 5 || scl === 6) return { meaning: 'Spam: delivered to Junk Email by default', risk: 'medium' };
  if (scl >= 7 && scl <= 9) return { meaning: 'High-confidence spam: Junk Email or quarantine by default', risk: 'medium' };
  return { meaning: UNKNOWN, risk: 'none' };
}

export function bclMeaning(bcl: number): { meaning: string; risk: FieldRisk } {
  if (bcl === 0) return { meaning: 'Not from a bulk sender', risk: 'none' };
  if (bcl >= 1 && bcl <= 3) return { meaning: 'Bulk sender that generates few complaints', risk: 'none' };
  if (bcl >= 4 && bcl <= 7) return { meaning: 'Bulk sender that generates a mixed number of complaints (7 is the default threshold)', risk: 'low' };
  if (bcl === 8 || bcl === 9) return { meaning: 'Bulk sender that generates many complaints', risk: 'low' };
  return { meaning: UNKNOWN, risk: 'none' };
}

/** compauth reason codes from Authentication-Results. */
export function compAuthReason(code: string): { meaning: string; risk: FieldRisk } {
  if (!/^\d{3}$/.test(code)) return { meaning: UNKNOWN, risk: 'none' };
  if (code === '000') return { meaning: 'Explicit authentication failure: the sender’s DMARC policy is reject or quarantine and the message failed it', risk: 'high' };
  if (code === '001') return { meaning: 'Implicit authentication failure: the sending domain publishes no or weak authentication and Microsoft could not vouch for it', risk: 'high' };
  if (code === '002') return { meaning: 'The organisation has a policy that forbids this sender / domain pair from sending spoofed mail', risk: 'high' };
  if (code === '010') return { meaning: 'Failed DMARC with reject or quarantine, and the From domain is one of the organisation’s own accepted domains (self-to-self spoofing)', risk: 'high' };
  if (code === '130') return { meaning: 'Passed: a trusted ARC sealer’s result overrode a DMARC failure', risk: 'low' };
  if (code[0] === '1' || code[0] === '7') return { meaning: 'Passed composite authentication', risk: 'none' };
  if (code[0] === '2') return { meaning: 'Soft pass: implicit authentication was partly satisfied', risk: 'low' };
  if (code[0] === '3') return { meaning: 'Not checked for composite authentication', risk: 'low' };
  if (code[0] === '4' || code[0] === '9') return { meaning: 'Composite authentication bypassed (for example by an allow entry or a mail flow rule)', risk: 'medium' };
  if (code[0] === '6') return { meaning: 'Implicit authentication failure, and the From domain is one of the organisation’s own accepted domains', risk: 'high' };
  return { meaning: UNKNOWN, risk: 'none' };
}

export const COMPAUTH_RESULT: Record<string, { meaning: string; risk: FieldRisk }> = {
  pass: { meaning: 'Composite authentication passed', risk: 'none' },
  fail: { meaning: 'Composite authentication failed: Microsoft treats the sender as spoofed', risk: 'high' },
  softpass: { meaning: 'Composite authentication soft-passed', risk: 'low' },
  softfail: { meaning: 'Composite authentication soft-failed', risk: 'medium' },
  none: { meaning: 'Composite authentication was not evaluated', risk: 'low' },
  other: { meaning: 'Composite authentication returned another result', risk: 'low' },
};

/** The action= part of a dmarc= result. */
export const DMARC_ACTION: Record<string, { meaning: string; risk: FieldRisk }> = {
  none: { meaning: 'The sender’s DMARC policy asks for no action', risk: 'none' },
  quarantine: { meaning: 'The sender’s DMARC policy asks for failing mail to be quarantined', risk: 'medium' },
  reject: { meaning: 'The sender’s DMARC policy asks for failing mail to be rejected', risk: 'high' },
  oreject: { meaning: 'Override reject: the sender’s policy is reject, but Microsoft accepted the message and sent it to Junk Email or quarantine instead', risk: 'high' },
  'pct.quarantine': { meaning: 'Quarantine, but the policy’s pct= excluded this message from enforcement', risk: 'medium' },
  'pct.reject': { meaning: 'Reject, but the policy’s pct= excluded this message from enforcement', risk: 'medium' },
  permerror: { meaning: 'The sender’s DMARC record could not be evaluated (permanent error)', risk: 'low' },
  temperror: { meaning: 'The sender’s DMARC record could not be fetched (temporary error)', risk: 'low' },
};

export const AUTH_AS: Record<string, { meaning: string; risk: FieldRisk }> = {
  anonymous: { meaning: 'Arrived from the internet without authenticating to Exchange Online', risk: 'none' },
  internal: { meaning: 'Sent by an authenticated user or server of the organisation', risk: 'none' },
  partner: { meaning: 'Arrived over a partner (inbound) connector', risk: 'none' },
};

export const ARC_CV: Record<string, { meaning: string; risk: FieldRisk }> = {
  none: { meaning: 'First ARC seal in the chain (no earlier seals to validate)', risk: 'none' },
  pass: { meaning: 'Earlier ARC seals validated', risk: 'none' },
  fail: { meaning: 'The ARC chain is broken: an earlier seal did not validate', risk: 'medium' },
};

export const MAILBOX_DELIVERY: Record<string, (v: string) => { meaning: string; risk: FieldRisk }> = {
  dest: (v) => v.toUpperCase() === 'J' ? { meaning: 'Delivered to Junk Email', risk: 'medium' } : v.toUpperCase() === 'I' ? { meaning: 'Delivered to the Inbox', risk: 'none' } : v.toUpperCase() === 'C' ? { meaning: 'Delivered to a custom folder', risk: 'none' } : { meaning: UNKNOWN, risk: 'none' },
  ucf: (v) => v === '1' ? { meaning: 'A user custom filter (inbox rule) matched', risk: 'low' } : { meaning: 'No user custom filter matched', risk: 'none' },
  jmr: (v) => v === '1' ? { meaning: 'The recipient’s junk mail rule decided the folder', risk: 'low' } : { meaning: 'The junk mail rule did not decide the folder', risk: 'none' },
  ofr: (v) => ({ meaning: `Folder override reason: ${v}`, risk: /spam|junk/i.test(v) ? 'medium' : 'none' }),
};

const ctrl = (s: string, n = 300) => s.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n);
const kvPairs = (value: string): [string, string][] => value.split(';').map((p) => p.trim()).filter(Boolean).slice(0, 80).map((p) => {
  const i = p.indexOf(':');
  return i > 0 ? [p.slice(0, i).trim(), p.slice(i + 1).trim()] as [string, string] : [p, ''] as [string, string];
});

function forefront(header: string, value: string): DecodedField[] {
  const out: DecodedField[] = [];
  const add = (key: string, v: string, meaning: string, risk: FieldRisk = 'none') => out.push({ header, key, value: ctrl(v, 200), meaning, risk });
  for (const [kRaw, v] of kvPairs(value)) {
    const k = kRaw.toUpperCase();
    const V = v.toUpperCase();
    switch (k) {
      case 'SFV': { const m = SFV[V]; add(k, v, m?.meaning ?? UNKNOWN, m?.risk ?? 'none'); break; }
      case 'CAT': { const m = CAT[V]; add(k, v, m?.meaning ?? UNKNOWN, m?.risk ?? 'none'); break; }
      case 'SCL': { const m = sclMeaning(Number(v)); add(k, v, /^-?\d+$/.test(v) ? m.meaning : UNKNOWN, m.risk); break; }
      case 'DIR': add(k, v, DIR[V] ?? UNKNOWN); break;
      case 'IPV': { const m = IPV[V]; add(k, v, m?.meaning ?? UNKNOWN, m?.risk ?? 'none'); break; }
      case 'SFTY': add(k, v, SFTY[v] ?? (v ? `Safety tip ${v} (not in the documented list)` : UNKNOWN), SFTY[v] ? (v === '9.25' ? 'low' : 'high') : 'none'); break;
      case 'SRV': add(k, v, V === 'BULK' ? 'Identified as bulk mail' : UNKNOWN, V === 'BULK' ? 'low' : 'none'); break;
      case 'CIP': add(k, v, 'Connecting IP address: the server that handed the message to Microsoft 365'); break;
      case 'CTRY': add(k, v, 'Country of the connecting IP, as Microsoft geolocates it'); break;
      case 'LANG': add(k, v, 'Language Microsoft detected in the message'); break;
      case 'H': add(k, v, 'HELO / EHLO name the connecting server announced'); break;
      case 'PTR': add(k, v || '(none)', v ? 'Reverse DNS (PTR) name of the connecting IP' : 'The connecting IP has no reverse DNS (PTR) record', v ? 'none' : 'low'); break;
      case 'ARC': add(k, v, 'ARC result Microsoft recorded at the trust boundary'); break;
      case 'SFS': case 'RULEID': add(k, v, 'Internal spam-rule identifiers that matched (Microsoft does not publish their meanings)'); break;
      case 'SFP': add(k, v, v === '1501' ? 'Spam filter policy: the sender matched a blocked sender or domain entry' : 'Spam filter policy code (meaning not published)', v === '1501' ? 'medium' : 'none'); break;
      case 'EFV': add(k, v, 'Exchange filter version'); break;
      default: add(k, v, UNKNOWN);
    }
  }
  return out;
}

function antispam(header: string, value: string): DecodedField[] {
  const out: DecodedField[] = [];
  for (const [kRaw, v] of kvPairs(value)) {
    const k = kRaw.toUpperCase();
    if (k === 'BCL') { const m = bclMeaning(Number(v)); out.push({ header, key: k, value: ctrl(v), meaning: /^\d+$/.test(v) ? m.meaning : UNKNOWN, risk: m.risk }); }
    else if (k === 'PCL') out.push({ header, key: k, value: ctrl(v), meaning: 'Phishing confidence level (no longer used by Microsoft)', risk: 'none' });
  }
  return out;
}

function mailboxDelivery(header: string, value: string): DecodedField[] {
  const out: DecodedField[] = [];
  for (const [kRaw, v] of kvPairs(value)) {
    const fn = MAILBOX_DELIVERY[kRaw.toLowerCase()];
    if (fn) { const m = fn(v); out.push({ header, key: kRaw, value: ctrl(v), ...m }); }
  }
  return out;
}

function authResults(header: string, value: string): DecodedField[] {
  const out: DecodedField[] = [];
  for (const r of parseAuthResults([value]).results) {
    if (r.method === 'compauth') {
      const res = COMPAUTH_RESULT[r.result];
      out.push({ header, key: 'compauth', value: r.result, meaning: res?.meaning ?? UNKNOWN, risk: res?.risk ?? 'none' });
      const reason = r.detail.match(/reason=(\d{3})/i)?.[1];
      if (reason) { const m = compAuthReason(reason); out.push({ header, key: 'compauth reason', value: reason, meaning: m.meaning, risk: m.risk }); }
    } else if (r.method === 'dmarc') {
      out.push({ header, key: 'dmarc', value: r.result, meaning: r.result === 'pass' ? 'The From domain passed DMARC' : r.result === 'fail' ? 'The From domain failed DMARC (neither SPF nor DKIM aligned)' : r.result === 'bestguesspass' ? 'No DMARC record, but SPF or DKIM would have aligned' : `DMARC result: ${r.result}`, risk: r.result === 'fail' ? 'high' : 'none' });
      const action = r.detail.match(/action=([a-z.]+)/i)?.[1]?.toLowerCase();
      if (action) { const m = DMARC_ACTION[action]; out.push({ header, key: 'dmarc action', value: action, meaning: m?.meaning ?? UNKNOWN, risk: m?.risk ?? 'none' }); }
    } else if (r.method === 'spf' || r.method === 'dkim') {
      out.push({ header, key: r.method, value: r.result, meaning: `${r.method.toUpperCase()} ${r.result}`, risk: r.result === 'fail' ? 'medium' : 'none' });
    } else if (r.method === 'arc') {
      out.push({ header, key: 'arc', value: r.result, meaning: r.result === 'pass' ? 'The ARC chain validated' : r.result === 'fail' ? 'The ARC chain failed to validate' : `ARC result: ${r.result}`, risk: r.result === 'fail' ? 'medium' : 'none' });
    }
  }
  return out;
}

function arcSeal(header: string, value: string): DecodedField[] {
  const out: DecodedField[] = [];
  const i = value.match(/\bi=(\d{1,2})/)?.[1];
  const cv = value.match(/\bcv=([a-z]+)/i)?.[1]?.toLowerCase();
  const d = value.match(/\bd=([a-z0-9.-]{1,253})/i)?.[1];
  if (cv) { const m = ARC_CV[cv]; out.push({ header, key: `cv${i ? ` (i=${i})` : ''}`, value: cv, meaning: `${m?.meaning ?? UNKNOWN}${d ? `; sealed by ${d}` : ''}`, risk: m?.risk ?? 'none' }); }
  return out;
}

const EXCHANGE: Record<string, (v: string) => { meaning: string; risk: FieldRisk }> = {
  'x-ms-exchange-organization-scl': (v) => sclMeaning(Number(v)),
  'x-ms-exchange-organization-authas': (v) => AUTH_AS[v.toLowerCase()] ?? { meaning: UNKNOWN, risk: 'none' },
  'x-ms-exchange-crosstenant-authas': (v) => AUTH_AS[v.toLowerCase()] ?? { meaning: UNKNOWN, risk: 'none' },
  'x-ms-exchange-organization-authsource': () => ({ meaning: 'The Exchange Online server that evaluated how the sender authenticated', risk: 'none' }),
  'x-ms-exchange-organization-messagedirectionality': (v) => ({ meaning: /^incoming$/i.test(v) ? 'Incoming: arrived from outside the organisation' : /^originating$/i.test(v) ? 'Originating: sent from inside the organisation' : UNKNOWN, risk: 'none' }),
  'x-ms-exchange-crosstenant-fromentityheader': (v) => ({ meaning: /^internet$/i.test(v) ? 'Arrived from the internet' : /^hosted$/i.test(v) ? 'Sent from a Microsoft 365 mailbox (hosted)' : /^internal$/i.test(v) ? 'Internal to the tenant' : UNKNOWN, risk: 'none' }),
  'x-ms-exchange-crosstenant-id': () => ({ meaning: 'Entra tenant ID that handled the message', risk: 'none' }),
  'x-ms-exchange-crosstenant-originalarrivaltime': () => ({ meaning: 'When Exchange Online first received the message', risk: 'none' }),
  'x-ms-exchange-organization-network-message-id': () => ({ meaning: 'Network message ID: search for it in Message Trace or EmailEvents (NetworkMessageId)', risk: 'none' }),
  'x-ms-exchange-crosstenant-network-message-id': () => ({ meaning: 'Network message ID: search for it in Message Trace or EmailEvents (NetworkMessageId)', risk: 'none' }),
  'x-ms-exchange-atpmessageproperties': (v) => ({ meaning: `Defender for Office 365 processing flags (${v.includes('SA') ? 'Safe Attachments' : ''}${v.includes('SA') && v.includes('SL') ? ', ' : ''}${v.includes('SL') ? 'Safe Links' : ''}${!v.includes('SA') && !v.includes('SL') ? 'none recognised' : ''})`, risk: 'none' }),
  'x-ms-exchange-organization-pcl': () => ({ meaning: 'Phishing confidence level (no longer used by Microsoft)', risk: 'none' }),
};

/** Decodes every Microsoft field in a header block. Hostile input: capped, control characters dropped, never throws. */
export function decodeMicrosoftHeaders(raw: string): DecodedField[] {
  const pairs = parseHeaderBlock(String(raw ?? '').slice(0, MAX_HEADER_BYTES));
  const out: DecodedField[] = [];
  const seen = new Map<string, number>();
  for (const [name, value] of pairs.slice(0, 400)) {
    const n = name.toLowerCase();
    const header = ctrl(name, 80);
    const copy = (seen.get(n) ?? 0) + 1;
    seen.set(n, copy);
    const untrusted = n.endsWith('-untrusted') ? UNTRUSTED_TENANT : (copy > 1 && (ONCE_AT_TOP.has(n) || n.startsWith('x-ms-exchange-organization-'))) ? LOWER_COPY : undefined;
    const start = out.length;
    if (n === 'x-forefront-antispam-report' || n === 'x-forefront-antispam-report-untrusted') out.push(...forefront(header, value));
    else if (n === 'x-microsoft-antispam' || n === 'x-microsoft-antispam-untrusted') out.push(...antispam(header, value));
    else if (n === 'x-microsoft-antispam-mailbox-delivery') out.push(...mailboxDelivery(header, value));
    else if (n === 'authentication-results' || n === 'arc-authentication-results' || n === 'authentication-results-original') out.push(...authResults(header, value.replace(/^\s*i=\d+;\s*/, '')));
    else if (n === 'arc-seal') out.push(...arcSeal(header, value));
    else if (EXCHANGE[n]) { const m = EXCHANGE[n](value.trim()); out.push({ header, key: '', value: ctrl(value, 200), ...m }); }
    if (untrusted) for (let i = start; i < out.length; i++) out[i].untrusted = untrusted;
    if (out.length >= 300) break;
  }
  return out.slice(0, 300);
}

/** True when the header block carries any Microsoft 365 field (used to decide whether to show the decoder). */
export const hasMicrosoftFields = (raw: string): boolean => /^(?:x-forefront-antispam-report|x-microsoft-antispam|x-ms-exchange-)/im.test(String(raw ?? '').slice(0, MAX_HEADER_BYTES));
