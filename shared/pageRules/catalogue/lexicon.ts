/**
 * Wording catalogue (data, pure): what the page says, keyed by meaning. The patterns are English only. A page in another
 * language is machine-translated to English in the Worker first (Azure Translator, the same path as the phishing and File
 * pages: worker/_lib/translate.ts, shared/phishing/language.ts translateForAnalysis), and these patterns then read the
 * translation as well as the original text. A hit found only in the translation says so in its evidence. When the page
 * could not be translated, that is a visible step and an info note, never a clean result.
 *
 * Every pattern is linear or bounded ({0,40}), so a 40,000-character corpus scans in microseconds.
 */
import { excerpt } from '../core';

export type LexKey = 'suspended' | 'verify' | 'urgency' | 'doc-shared' | 'prize' | 'seed' | 'allow-notifications' | 'invest-returns' | 'shop-discount' | 'claim';

export const LEXICON: Readonly<Record<LexKey, RegExp>> = {
  suspended: /\byour (?:account|mailbox|access|card|wallet)\b[^.!\n]{0,30}\b(?:has been|will be|is) (?:suspended|locked|limited|disabled|closed|deactivated|restricted)/i,
  verify: /\b(?:verify|confirm|validate|re-?activate|unlock|restore)\s+(?:your\s+)?(?:identity|account|mailbox|wallet|payment (?:details|information)|billing|access)/i,
  urgency: /\b(?:within|in the next) (?:12|24|48|72) hours\b|\b(?:immediately|right away)\b[^.!\n]{0,40}\b(?:account|access|suspend|lose|deleted)|\b(?:expires?|will be deleted) (?:today|in \d{1,2} (?:minutes|hours))/i,
  'doc-shared': /\b(?:review (?:and|&) sign|document (?:has been )?shared with you|shared (?:a|the) (?:file|document|folder)|secure (?:document|file|message)|view (?:the )?(?:document|file|invoice)|(?:encrypted|protected) (?:document|message|file)|e-?signature|please sign|you have (?:a )?new (?:document|fax|voicemail)|access (?:the )?(?:shared )?(?:file|document)|review (?:the )?document)\b/i,
  prize: /\bcongratulations\b[^.!\n]{0,60}\b(?:won|winner|selected)\b|\bclaim (?:your )?(?:prize|reward|gift|airdrop|tokens)\b|\byou(?:'ve| have) (?:been selected|won)\b|\bfree (?:gift|iphone|crypto|giveaway)\b/i,
  seed: /\b(?:recovery|seed|secret|mnemonic|backup)\s+(?:phrase|words)\b/i,
  'allow-notifications': /\b(?:click|press|tap)\s+["“']?allow["”']?\s+(?:to|if)\s+(?:confirm|verify|prove|continue|watch|download|access|you are)/i,
  'invest-returns': /\bguaranteed (?:returns?|profits?|income)\b|\b(?:earn|profit|returns?) (?:of |up to )?\d{1,3}(?:\.\d+)?\s?% (?:daily|per day|a day|weekly|per week)\b|\b(?:double|triple) your (?:money|investment|bitcoin|crypto)\b|\brisk-?free (?:investment|returns?|profits?)\b/i,
  'shop-discount': /\b(?:[7-9]\d)\s?% off\b|\bup to (?:[7-9]\d)\s?% (?:off|discount)\b|\b(?:closing down|clearance|liquidation) sale\b[^.\n]{0,40}\b(?:[6-9]\d)\s?%/i,
  claim: /\b(?:claim (?:your )?(?:airdrop|tokens?|rewards?|nft)|connect (?:your )?wallet to (?:claim|verify|continue|receive|validate)|eligible for (?:the )?airdrop|revoke (?:your )?approvals?|wallet (?:validation|verification|sync|rectification|migration))\b/i,
};

/** Where a wording hit was read: the page's own text, or its machine translation into English. */
export interface LexHit { text: string; index: number; translated: boolean }
export type LexHits = Partial<Record<LexKey, LexHit>>;

/**
 * The page's machine translation into English, as the analysis receives it (shared/pageCapture.ts PageTranslation):
 * the translated text and the language it came from.
 */
export interface TranslatedWording { text: string; languageName: string }

/** First hit per key: in the page's own text first, else in its English translation. */
export function lexicon(text: string, translation?: TranslatedWording | null): LexHits {
  const out: LexHits = {};
  for (const [key, re] of Object.entries(LEXICON) as [LexKey, RegExp][]) {
    const m = text ? re.exec(text) : null;
    if (m) { out[key] = { index: m.index, translated: false, text: `“${excerpt(text, m.index, m[0].length, 160)}”` }; continue; }
    const t = translation?.text ? re.exec(translation.text) : null;
    if (t) out[key] = { index: t.index, translated: true, text: `“${excerpt(translation!.text, t.index, t[0].length, 160)}”` };
  }
  return out;
}

/** The current translation's note for a hit read from it (" (machine-translated from German)"), else "". */
export const translatedNote = (h: { translated: boolean } | undefined, translation?: TranslatedWording | null): string =>
  (h?.translated ? ` (machine-translated from ${translation?.languageName ?? 'another language'})` : '');

/** Fake security / tech-support scam wording (the scareware rules reuse it). */
export const SCAM_RULES: readonly { id: string; label: string; re: RegExp }[] = [
  { id: 'infected', label: 'claims the device is infected or locked', re: /\b(?:your|this) (?:computer|pc|device|mac|iphone|system|windows)\b[^.!\n]{0,40}\b(?:is|has been|may be) (?:infected|compromised|blocked|locked|hacked|at risk)/i },
  { id: 'virus', label: 'virus or malware alert', re: /\b(?:virus(?:es)?|trojan|spyware|malware|pornographic spyware)\b[^.!\n]{0,30}\b(?:detected|found|alert)/i },
  { id: 'call', label: 'urges a phone call to support', re: /\b(?:call|contact|phone)\b[^.!\n]{0,40}\b(?:support|technician|helpline|help desk|microsoft|apple|windows|security team)\b[^\n]{0,40}(?:\+?\d[\d\s().-]{8,}\d)/i },
  { id: 'dont-close', label: 'tells the visitor not to close or restart', re: /\b(?:do not|don't|never)\s+(?:close|restart|shut down|turn off|ignore)\b[^.!\n]{0,30}\b(?:this|your) (?:window|page|browser|computer|pc|device)/i },
  { id: 'error-code', label: 'fake system error code', re: /\b(?:error|ref(?:erence)?)\s*(?:code|#|no\.?)\s*[:#]?\s*(?:0x[0-9a-f]{4,}|#?dw\d{3,}|[a-z]{2,4}\d{3,})/i },
  { id: 'defender', label: 'impersonates a security product alert', re: /\b(?:windows defender|microsoft defender|windows security|mcafee|norton|apple security)\s+(?:alert|warning|notification|has detected)/i },
];

/** Every scam pattern that matches `text` (else its English translation), with a 200-character excerpt. */
export function scamHits(text: string, translation?: TranslatedWording | null): { id: string; label: string; ev: string }[] {
  return SCAM_RULES.flatMap((r) => {
    const m = text ? r.re.exec(text) : null;
    if (m) return [{ id: r.id, label: r.label, ev: `${r.label}: “${excerpt(text, m.index, m[0].length, 200)}”` }];
    const t = translation?.text ? r.re.exec(translation.text) : null;
    return t ? [{ id: r.id, label: r.label, ev: `${r.label}${translatedNote({ translated: true }, translation)}: “${excerpt(translation!.text, t.index, t[0].length, 200)}”` }] : [];
  });
}
