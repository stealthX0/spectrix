/** Domain helpers for the phishing modules. Pure, runtime-agnostic. */
import { normalizeHostname } from '../domain';
import { parseTargetUrl } from '../url';

/** Public-suffix-aware registrable domain of a host ("mail.example.co.uk" -> "example.co.uk"). Null for IPs and junk. */
export function registrableOf(host: string | null | undefined): string | null {
  if (!host) return null;
  const h = normalizeHostname(host);
  if (!h) return null;
  const r = parseTargetUrl(`http://${h}`);
  return r.ok ? (r.value.registrableDomain ?? h) : h;
}

export function sameOrg(a: string | null | undefined, b: string | null | undefined): boolean {
  const x = registrableOf(a);
  const y = registrableOf(b);
  return !!x && !!y && x === y;
}

/**
 * Large mail platforms that run one mail system under several registrable domains. Microsoft 365 / Exchange Online relays a
 * message through *.protection.outlook.com, *.outlook.office365.com and *.prod.outlook.com and signs its results as
 * mx.microsoft.com; treating those as separate organisations broke the trust boundary inside Microsoft's own network.
 */
const MAIL_PLATFORM_ORGS: Record<string, string> = {
  'outlook.com': 'microsoft', 'office365.com': 'microsoft', 'microsoft.com': 'microsoft', 'exchangelabs.com': 'microsoft',
};

/** Organisation key for trust decisions: the platform for the domains of one mail platform, else the registrable domain. */
export const orgKey = (registrable: string | null | undefined): string | null => (registrable ? MAIL_PLATFORM_ORGS[registrable] ?? registrable : null);

/** Consumer mailbox providers: a Reply-To / From here says nothing about the organisation a message claims to be from. */
export const FREE_MAIL = new Set([
  'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com', 'msn.com', 'yahoo.com', 'ymail.com', 'aol.com', 'icloud.com', 'me.com', 'mac.com',
  'proton.me', 'protonmail.com', 'pm.me', 'gmx.com', 'gmx.net', 'mail.com', 'yandex.com', 'yandex.ru', 'zoho.com', 'tutanota.com', 'tuta.io', 'fastmail.com',
  'hotmail.co.uk', 'hotmail.fr', 'hotmail.de', 'live.co.uk', 'outlook.fr', 'outlook.de', 'yahoo.co.uk', 'yahoo.fr', 'yahoo.de', 'web.de', 'gmx.de', 'gmx.at', 't-online.de',
  'orange.fr', 'free.fr', 'laposte.net', 'libero.it', 'mail.ru', 'qq.com', '163.com',
  'yahoo.in', 'yahoo.co.in', 'yahoo.ca', 'yahoo.com.au', 'yahoo.es', 'yahoo.it', 'yahoo.co.jp', 'rocketmail.com', 'aol.co.uk', 'aim.com', 'hotmail.it', 'hotmail.es',
  'outlook.in', 'outlook.es', 'outlook.it', 'live.in', 'live.fr', 'live.de', 'msn.cn', 'zohomail.com', 'zohomail.in', 'rediffmail.com', 'yandex.ua', 'ya.ru', 'inbox.ru',
  'list.ru', 'bk.ru', 'naver.com', 'daum.net', 'hanmail.net', '126.com', 'sina.com', 'comcast.net', 'att.net', 'sbcglobal.net', 'verizon.net', 'cox.net', 'charter.net',
  'btinternet.com', 'sky.com', 'virginmedia.com', 'mail.de', 'posteo.de', 'seznam.cz', 'wp.pl', 'o2.pl', 'interia.pl', 'hushmail.com', 'mailfence.com',
]);
export const isFreeMail = (domain: string | null | undefined): boolean => {
  const r = registrableOf(domain);
  return !!r && FREE_MAIL.has(r);
};

/** Domains whose WHOIS / DNS posture or website says nothing about a sender: consumer mailboxes and the large mail platforms. */
const PLATFORM_DOMAINS = new Set([
  ...FREE_MAIL, 'google.com', 'microsoft.com', 'outlook.com', 'office365.com', 'amazonses.com', 'amazon.com', 'sendgrid.net', 'sendgrid.com', 'mailchimp.com', 'mcsv.net', 'mandrillapp.com',
  'mailgun.org', 'mailgun.com', 'sparkpostmail.com', 'salesforce.com', 'exacttarget.com', 'constantcontact.com', 'hubspot.com', 'hubspotemail.net', 'zendesk.com', 'servicenow.com', 'sendinblue.com', 'brevo.com',
]);
export const isPlatformDomain = (d: string | null | undefined) => { const r = registrableOf(d); return !!r && PLATFORM_DOMAINS.has(r); };

/** Mail gateways / security relays that sit in front of a mailbox: the IP they report is theirs, not the true sender's. */
export const GATEWAY_ORGS = new Set([
  'pphosted.com', 'proofpoint.com', 'ppe-hosted.com', 'mimecast.com', 'mimecast-offshore.com', 'messagelabs.com', 'symanteccloud.com', 'barracudanetworks.com',
  'cudasvc.com', 'iphmx.com', 'sophos.com', 'trendmicro.com', 'trendmicro.eu', 'forcepoint.net', 'mailcontrol.com', 'fireeyecloud.com', 'agari.com', 'hornetsecurity.com',
  'antispamcloud.com', 'spamh.com', 'mailguard.com.au', 'cloudfilter.net',
]);
