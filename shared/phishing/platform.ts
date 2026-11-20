/**
 * Notification impersonation (no network, no brand list beyond the signing / sharing platforms below).
 *
 * A compromised or look-alike mailbox sends a message dressed as a platform notification ("RSign eSign Reminder",
 * "DocuSign: review and sign"), with the real platform's link as a fallback for credibility and the main button pointing
 * somewhere else (often through a marketing click-tracker that hides the destination). Such mail authenticates perfectly,
 * because it really comes from the compromised mailbox, so only the contradiction between what it claims to be and how it
 * is built gives it away:
 *   1. it claims to be a signing / sharing platform's notification, yet it comes from someone else's mailbox, and its
 *      call-to-action does not go to that platform;
 *   2. the body presents the request as coming from the RECIPIENT'S OWN organisation (an address at the recipient's domain
 *      in a "From:" line, or the recipient's organisation as the sign-off) while the message arrived from outside.
 */
import { makeFinding } from './findings';
import { isFreeMail, registrableOf, sameOrg } from './domains';
import type { Finding } from './types';

export interface NotificationInput {
  subject: string | null;
  /** Plain text of the message (receiver banners already removed). */
  text: string;
  fromDomain: string | null;
  display: string | null;
  /** Domains of the To recipients. */
  recipientDomains: string[];
  /** Links found in the message body (not the sender-domain pseudo-link), with their visible text. */
  links: { url: string; text: string | null; registrableDomain: string | null }[];
}

interface Platform { name: string; re: RegExp; domains: string[] }

/** Signing and file-sharing services whose notifications are routinely imitated. A genuine notification links to these domains. */
export const NOTIFICATION_PLATFORMS: Platform[] = [
  { name: 'DocuSign', re: /\bdocu-?sign\b/i, domains: ['docusign.com', 'docusign.net'] },
  { name: 'RSign', re: /\brsign\b/i, domains: ['rsign.com', 'rsign.org', 'rpost.com', 'rpost.net'] },
  { name: 'Adobe Sign', re: /\b(adobe ?(acrobat )?sign|echosign)\b/i, domains: ['adobesign.com', 'echosign.com', 'adobe.com'] },
  { name: 'Dropbox Sign', re: /\b(dropbox sign|hellosign)\b/i, domains: ['hellosign.com', 'dropboxsign.com', 'dropbox.com'] },
  { name: 'PandaDoc', re: /\bpandadoc\b/i, domains: ['pandadoc.com', 'pandadoc.net'] },
  { name: 'SignNow', re: /\bsignnow\b/i, domains: ['signnow.com'] },
  { name: 'Zoho Sign', re: /\bzoho ?sign\b/i, domains: ['zoho.com', 'zoho.eu', 'zohosign.com'] },
  { name: 'OneSpan Sign', re: /\b(onespan sign|esignlive)\b/i, domains: ['esignlive.com', 'onespan.com'] },
  { name: 'SharePoint / OneDrive', re: /\b(sharepoint|onedrive)\b/i, domains: ['sharepoint.com', 'sharepointonline.com', 'onedrive.com', 'live.com', 'microsoft.com', '1drv.ms'] },
  { name: 'WeTransfer', re: /\bwetransfer\b/i, domains: ['wetransfer.com', 'we.tl'] },
];

/** Wording that makes a message a signing / sharing NOTIFICATION rather than a message that merely mentions a platform. */
const NOTIFICATION_WORDING = /\b(review and (e-?)?sign|view (&|and) sign|sign (the |your )?(document|agreement)|e-?sign(ature)? (reminder|request|requested)|electronic(ally)? sign|signature (request|requested|required)|document (was|has been) (sent|shared) (to|for|with) you|shared (a |an )?(file|document|folder) with you|envelope\b)/i;
/** Visible text of a button or link that performs the action. */
const CTA_TEXT = /\b(view|review|sign|open|access|download|accept|start)\b[^.]{0,30}\b(document|agreement|file|envelope|contract|policy|here)\b|^\s*(view|review|sign|open|access|download)\b/i;

/** Click-tracking and redirect domains of bulk mailing services: they hide the real destination behind a redirect. */
const TRACKER = /^(klclick\d*\.com|list-manage\.com|mailchi\.mp|sendgrid\.net|hubspotlinks\.com|hs-sites\.com|mandrillapp\.com|cmail\d+\.com|createsend\d*\.com|rs6\.net|mjt\.lu|sparkpostmail\.com|mlsend\.com|sendibt\d*\.com|exct\.net|mailgun\.org|awstrack\.me)$/;
export const isClickTracker = (registrable: string | null | undefined): boolean => !!registrable && TRACKER.test(registrable);

const compact = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, '');
const onDomains = (reg: string | null, domains: string[]) => !!reg && domains.some((d) => reg === d || reg.endsWith(`.${d}`));

export function analyzeNotificationImpersonation(i: NotificationInput): Finding[] {
  const out: Finding[] = [];
  const fromReg = registrableOf(i.fromDomain);
  if (!fromReg) return out;
  const hay = `${i.subject ?? ''}\n${i.text.slice(0, 20_000)}`;

  /* 1. a platform notification that is neither sent by the platform nor links to it for its main action */
  const platform = NOTIFICATION_PLATFORMS.find((p) => p.re.test(hay));
  const isNotification = NOTIFICATION_WORDING.test(hay);
  if (platform && isNotification && !onDomains(fromReg, platform.domains)) {
    const foreign = (l: NotificationInput['links'][number]) => !onDomains(l.registrableDomain, platform.domains) && !sameOrg(l.registrableDomain, fromReg);
    const ctas = i.links.filter((l) => l.text && CTA_TEXT.test(l.text));
    const badCta = ctas.find(foreign);
    const platformLink = i.links.find((l) => onDomains(l.registrableDomain, platform.domains));
    if (badCta || !platformLink) {
      const viaTracker = badCta && isClickTracker(badCta.registrableDomain);
      out.push(makeFinding({
        id: 'notification_platform_impersonation', dimension: 'url', severity: badCta ? 'high' : 'medium', reliability: badCta ? 'high' : 'medium',
        title: badCta
          ? `Poses as a notification from ${platform.name}, but its "${badCta.text!.slice(0, 40)}" button goes to ${badCta.registrableDomain ?? 'another site'}`
          : `Poses as a notification from ${platform.name} but is sent from ${fromReg} and never links to ${platform.name}`,
        detail: `The message is dressed as a ${platform.name} signing / sharing notification, yet it was sent from ${fromReg}${i.display ? ` ("${i.display}")` : ''}, not by ${platform.name}. ${badCta
          ? `Its main button leads to ${badCta.registrableDomain ?? badCta.url}${viaTracker ? ', a bulk-mail click-tracking redirect that hides the real destination,' : ''} instead of ${platform.domains[0]}.${platformLink ? ` A genuine ${platform.name} link is included as a fallback, which lends the message credibility.` : ''}`
          : `None of its links go to ${platform.name}.`} Genuine notifications come from the platform and link to it. This pattern is typical of a compromised partner mailbox sending a credential-phishing lure, and it passes SPF, DKIM and DMARC because the mailbox is real.`,
        source: 'notification-analysis', exactness: 'exact', trust: 'derived',
        evidence: [`Sender: ${i.fromDomain}`, ...(badCta ? [`"${badCta.text!.slice(0, 60)}" → ${badCta.url.slice(0, 120)}`] : []), ...(platformLink ? [`${platform.name} link: ${platformLink.url.slice(0, 80)}`] : [])],
        indicator: badCta ? { type: 'url', value: badCta.url } : { type: 'domain', value: i.fromDomain! },
      }));
    }
  }

  /* 2. the body claims the request comes from the recipient's own organisation */
  const recipients = [...new Set(i.recipientDomains.map((d) => registrableOf(d)).filter((r): r is string => !!r && !isFreeMail(r) && !sameOrg(r, fromReg)))];
  for (const rec of recipients) {
    const esc = rec.replace(/[.]/g, '\\.');
    const label = rec.split('.')[0];
    // "From: Acme (someone@acme.com)" — but not a quoted reply header, which is followed by Sent: / Date:
    const fromLine = new RegExp(`\\bfrom:\\s{0,20}[^\\n@]{0,60}?[\\w.+-]+@(?:[\\w-]+\\.)*${esc}\\b`, 'i').exec(i.text);
    const quoted = fromLine && /\b(sent|date|gesendet|envoy[ée]|enviado|inviato):/i.test(i.text.slice(fromLine.index, fromLine.index + 300));
    const reply = /^\s*(re|aw|sv|antw|fw|fwd|tr|wg)\s*:/i.test(i.subject ?? '');
    const signOff = new RegExp(`\\b(thank you|thanks|regards|sincerely|cordialement|best)[,!.]?\\s*\\n\\s*([^\\n]{2,40})`, 'i').exec(i.text);
    const signsAsRecipient = !!signOff && label.length >= 4 && compact(signOff[2]).startsWith(compact(label));
    const claimsFrom = !!fromLine && !quoted && !reply;
    if (claimsFrom || signsAsRecipient) {
      out.push(makeFinding({
        id: 'content_claims_recipient_org', dimension: 'content', severity: claimsFrom ? 'high' : 'medium', reliability: claimsFrom ? 'high' : 'medium',
        title: `Presents the request as coming from your own organisation (${rec}), but it was sent from ${fromReg}`,
        detail: `${claimsFrom ? `The body names an address at ${rec} as the sender` : `The message is signed as ${signOff![2].trim()}`}, yet it arrived from outside, from ${fromReg}. A colleague's request would come from your own mail system. Phishing kits insert the recipient's organisation to make a lure look internal.`,
        source: 'notification-analysis', exactness: 'exact', trust: 'derived',
        evidence: [claimsFrom ? fromLine![0].replace(/\s+/g, ' ').slice(0, 100) : `Sign-off: ${signOff![0].replace(/\s+/g, ' ').slice(0, 80)}`, `Sender: ${i.fromDomain}`],
        indicator: { type: 'domain', value: i.fromDomain! },
      }));
      break;
    }
  }
  return out;
}
