/**
 * Wording catalogue (data, pure): what the page says, keyed by meaning and language. Every language is always scanned
 * (attackers mislabel `lang`); the capture's `lang` is only context. The English entries are the patterns the wording
 * rules used before; the other languages are first drafts and each needs a native speaker's review (record the
 * reviewer in the pull request that changes it).
 *
 * Regex notes: JavaScript word boundaries (\b) are ASCII-only, even with the u flag, so no \b is placed next to a
 * non-ASCII letter. Every pattern is linear or bounded ({0,40}), so a 40,000-character corpus scans in microseconds.
 */
import { excerpt } from '../core';

export type Lang = 'en' | 'de' | 'fr' | 'es' | 'pt' | 'it' | 'nl' | 'pl' | 'tr' | 'ja';
export type LexKey = 'suspended' | 'verify' | 'urgency' | 'doc-shared' | 'prize' | 'seed' | 'allow-notifications' | 'invest-returns' | 'shop-discount' | 'claim';

export const LANG_NAMES: Readonly<Record<Lang, string>> = { en: 'English', de: 'German', fr: 'French', es: 'Spanish', pt: 'Portuguese', it: 'Italian', nl: 'Dutch', pl: 'Polish', tr: 'Turkish', ja: 'Japanese' };

export const LEXICON: Readonly<Record<LexKey, Partial<Record<Lang, RegExp>>>> = {
  suspended: {
    en: /\byour (?:account|mailbox|access|card|wallet)\b[^.!\n]{0,30}\b(?:has been|will be|is) (?:suspended|locked|limited|disabled|closed|deactivated|restricted)/i,
    de: /\bihr (?:konto|postfach|zugang|karte)\b[^.!\n]{0,40}(?:wurde|wird|ist)\s+(?:vorübergehend\s+)?(?:gesperrt|eingeschränkt|deaktiviert|geschlossen)/i,
    fr: /\bvotre (?:compte|messagerie|accès|carte)[^.!\n]{0,40}(?:a été|sera|est)\s+(?:temporairement\s+)?(?:suspendu|bloqué|limité|désactivé|fermé)/i,
    es: /\bsu (?:cuenta|buzón|acceso|tarjeta)[^.!\n]{0,40}(?:ha sido|será|está)\s+(?:temporalmente\s+)?(?:suspendida|bloqueada|limitada|desactivada|suspendido|bloqueado)/i,
    pt: /\bsua (?:conta|caixa de correio|senha|cartão)[^.!\n]{0,40}(?:foi|será|está)\s+(?:temporariamente\s+)?(?:suspensa|bloqueada|limitada|desativada|suspenso|bloqueado)/i,
    it: /\bil tuo (?:account|conto|accesso)[^.!\n]{0,40}(?:è stato|sarà|è)\s+(?:temporaneamente\s+)?(?:sospeso|bloccato|limitato|disattivato)/i,
    nl: /\b(?:uw|je) (?:account|rekening|mailbox)\b[^.!\n]{0,40}(?:is|wordt)\s+(?:tijdelijk\s+)?(?:geblokkeerd|opgeschort|beperkt|gedeactiveerd)/i,
    pl: /\btwoje konto\b[^.!\n]{0,40}(?:zostało|zostanie)\s+(?:zablokowane|zawieszone|ograniczone)/i,
    tr: /\bhesab(?:ınız|iniz)\b[^.!\n]{0,40}(?:askıya alın|kilitlen|engellen|kısıtlan)/i,
    ja: /アカウント[^。\n]{0,20}(?:停止|凍結|制限|ロック)/,
  },
  verify: {
    en: /\b(?:verify|confirm|validate|re-?activate|unlock|restore)\s+(?:your\s+)?(?:identity|account|mailbox|wallet|payment (?:details|information)|billing|access)/i,
    de: /\b(?:bestätigen|verifizieren|aktualisieren)\s+sie\s+(?:ihr(?:e|en)?\s+)?(?:identität|konto|zahlungsdaten|daten)/i,
    fr: /\b(?:vérifie[rz]|confirme[rz]|valide[rz]|mett(?:ez|re) à jour)\s+(?:votre|vos)\s+(?:identité|compte|informations|coordonnées)/i,
    es: /\b(?:verifi(?:que|car)|confirm(?:e|ar)|valid(?:e|ar)|actuali(?:ce|zar))\s+(?:su|sus)\s+(?:identidad|cuenta|datos|información)/i,
    pt: /\b(?:verifi(?:que|car)|confirm(?:e|ar)|valid(?:e|ar)|atualiz(?:e|ar))\s+(?:a\s+)?(?:sua|seus|suas)\s+(?:identidade|conta|dados|informações)/i,
    it: /\b(?:verifica(?:re)?|conferma(?:re)?|aggiorna(?:re)?)\s+(?:la tua|il tuo|i tuoi)\s+(?:identità|account|dati)/i,
    nl: /\b(?:verifieer|bevestig)\s+(?:uw|je)\s+(?:identiteit|account|gegevens)/i,
    ja: /(?:本人確認|アカウント(?:の)?確認)を(?:お願い|行って|完了)/,
  },
  urgency: {
    en: /\b(?:within|in the next) (?:12|24|48|72) hours\b|\b(?:immediately|right away)\b[^.!\n]{0,40}\b(?:account|access|suspend|lose|deleted)|\b(?:expires?|will be deleted) (?:today|in \d{1,2} (?:minutes|hours))/i,
    de: /\binnerhalb (?:von )?(?:12|24|48|72) stunden\b/i,
    fr: /\b(?:dans les|sous) (?:12|24|48|72) (?:heures|h)\b/i,
    es: /\b(?:en las próximas|dentro de(?: las)?) (?:12|24|48|72) horas\b/i,
    pt: /\b(?:nas próximas|dentro de|em até) (?:12|24|48|72) horas\b/i,
    it: /\bentro (?:12|24|48|72) ore\b/i,
    nl: /\bbinnen (?:12|24|48|72) uur\b/i,
    ja: /(?:12|24|48|72)時間以内/,
  },
  'doc-shared': {
    en: /\b(?:review (?:and|&) sign|document (?:has been )?shared with you|shared (?:a|the) (?:file|document|folder)|secure (?:document|file|message)|view (?:the )?(?:document|file|invoice)|(?:encrypted|protected) (?:document|message|file)|e-?signature|please sign|you have (?:a )?new (?:document|fax|voicemail)|access (?:the )?(?:shared )?(?:file|document)|review (?:the )?document)\b/i,
    de: /\b(?:hat (?:ein|eine) (?:dokument|datei) (?:mit ihnen )?geteilt|dokument (?:ansehen|anzeigen|prüfen)|sicheres dokument)/i,
    fr: /\b(?:a partagé (?:un|le) (?:document|fichier)|afficher le document|consulter le document|document sécurisé)/i,
    es: /\b(?:ha compartido (?:un|el) (?:documento|archivo)|ver (?:el )?documento|documento seguro)/i,
    pt: /\b(?:compartilhou (?:um|o) (?:documento|arquivo)|visualizar (?:o )?documento|documento seguro)/i,
    it: /\b(?:ha condiviso (?:un|il) (?:documento|file)|visualizza (?:il )?documento|documento protetto)/i,
  },
  prize: {
    en: /\bcongratulations\b[^.!\n]{0,60}\b(?:won|winner|selected)\b|\bclaim (?:your )?(?:prize|reward|gift|airdrop|tokens)\b|\byou(?:'ve| have) (?:been selected|won)\b|\bfree (?:gift|iphone|crypto|giveaway)\b/i,
    de: /\bherzlichen glückwunsch\b[^.!\n]{0,60}(?:gewonnen|ausgewählt)/i,
    fr: /\bfélicitations\b[^.!\n]{0,60}(?:gagné|sélectionné)/i,
    es: /\bfelicidades\b[^.!\n]{0,60}(?:ganado|seleccionado)|\benhorabuena\b[^.!\n]{0,60}(?:ganado|seleccionado)/i,
    pt: /\bparabéns\b[^.!\n]{0,60}(?:ganhou|selecionado)/i,
    it: /\bcongratulazioni\b[^.!\n]{0,60}(?:vinto|selezionato)/i,
  },
  seed: {
    en: /\b(?:recovery|seed|secret|mnemonic|backup)\s+(?:phrase|words)\b/i,
    de: /\b(?:wiederherstellungs-?phrase|seed-?phrase|wiederherstellungsw(?:ö|oe)rter|geheime wiederherstellungsphrase)/i,
    fr: /\bphrase (?:de récupération|secrète|mnémonique)|\bmots de récupération/i,
    es: /\bfrase (?:semilla|de recuperación|secreta)|\bpalabras de recuperación/i,
    pt: /\bfrase (?:semente|de recuperação|secreta)|\bpalavras de recuperação/i,
    it: /\bfrase (?:di recupero|segreta|seed)/i,
    ja: /(?:シードフレーズ|リカバリーフレーズ|秘密のリカバリーフレーズ)/,
  },
  'allow-notifications': {
    en: /\b(?:click|press|tap)\s+["“']?allow["”']?\s+(?:to|if)\s+(?:confirm|verify|prove|continue|watch|download|access|you are)/i,
    de: /\bklicken sie auf\s+["„']?zulassen/i,
    fr: /\bcliquez sur\s+["«']?\s*autoriser/i,
    es: /\bhaga clic en\s+["«']?permitir|\bpulse\s+["«']?permitir/i,
    pt: /\bclique em\s+["“']?permitir/i,
    it: /\bfai clic su\s+["“']?consenti|\bclicca su\s+["“']?consenti/i,
  },
  'invest-returns': {
    en: /\bguaranteed (?:returns?|profits?|income)\b|\b(?:earn|profit|returns?) (?:of |up to )?\d{1,3}(?:\.\d+)?\s?% (?:daily|per day|a day|weekly|per week)\b|\b(?:double|triple) your (?:money|investment|bitcoin|crypto)\b|\brisk-?free (?:investment|returns?|profits?)\b/i,
    de: /\bgarantierte (?:rendite|gewinne)\b/i,
    fr: /\b(?:rendement|profits?) garanti/i,
    es: /\b(?:rentabilidad|ganancias|beneficios) garantizad/i,
    pt: /\b(?:retorno|lucros?|rendimentos?) garantid/i,
    it: /\b(?:rendimenti|profitti) garantit/i,
  },
  'shop-discount': {
    en: /\b(?:[7-9]\d)\s?% off\b|\bup to (?:[7-9]\d)\s?% (?:off|discount)\b|\b(?:closing down|clearance|liquidation) sale\b[^.\n]{0,40}\b(?:[6-9]\d)\s?%/i,
    de: /\b(?:[7-9]\d)\s?% rabatt\b|\bräumungsverkauf/i,
    fr: /-(?:[7-9]\d)\s?%|\b(?:[7-9]\d)\s?% de (?:réduction|remise)\b/i,
    es: /\b(?:[7-9]\d)\s?% de descuento\b|\bliquidación total\b/i,
    pt: /\b(?:[7-9]\d)\s?% de desconto\b|\bqueima de estoque\b/i,
    it: /\b(?:[7-9]\d)\s?% di sconto\b|\bsvendita totale\b/i,
  },
  claim: {
    en: /\b(?:claim (?:your )?(?:airdrop|tokens?|rewards?|nft)|connect (?:your )?wallet to (?:claim|verify|continue|receive|validate)|eligible for (?:the )?airdrop|revoke (?:your )?approvals?|wallet (?:validation|verification|sync|rectification|migration))\b/i,
    de: /\b(?:airdrop (?:beanspruchen|abholen)|wallet (?:verbinden|validieren),? um)/i,
    fr: /\b(?:réclamez (?:votre|vos) (?:airdrop|jetons)|connectez votre portefeuille pour)/i,
    es: /\b(?:reclame (?:su|sus) (?:airdrop|tokens)|conecte su billetera para)/i,
    pt: /\b(?:resgate (?:seu|seus) (?:airdrop|tokens)|conecte sua carteira para)/i,
  },
};

export interface LexHit { lang: Lang; text: string; index: number }
export type LexHits = Partial<Record<LexKey, LexHit>>;

/** First hit per key across every language (English first), as a short quoted excerpt with its language and position. */
export function lexicon(text: string): LexHits {
  const out: LexHits = {};
  if (!text) return out;
  for (const [key, langs] of Object.entries(LEXICON) as [LexKey, Partial<Record<Lang, RegExp>>][]) {
    for (const [lang, re] of Object.entries(langs) as [Lang, RegExp][]) {
      const m = re.exec(text);
      if (m) { out[key] = { lang, index: m.index, text: `“${excerpt(text, m.index, m[0].length, 160)}”` }; break; }
    }
  }
  return out;
}

/** " (German)" for a non-English hit, else "": shown next to evidence so the analyst knows which entry matched. */
export const langNote = (h: LexHit | undefined): string => (h && h.lang !== 'en' ? ` (${LANG_NAMES[h.lang]})` : '');

/** Fake security / tech-support scam wording (English; the scareware rules reuse it). */
export const SCAM_RULES: readonly { id: string; label: string; re: RegExp }[] = [
  { id: 'infected', label: 'claims the device is infected or locked', re: /\b(?:your|this) (?:computer|pc|device|mac|iphone|system|windows)\b[^.!\n]{0,40}\b(?:is|has been|may be) (?:infected|compromised|blocked|locked|hacked|at risk)/i },
  { id: 'virus', label: 'virus or malware alert', re: /\b(?:virus(?:es)?|trojan|spyware|malware|pornographic spyware)\b[^.!\n]{0,30}\b(?:detected|found|alert)/i },
  { id: 'call', label: 'urges a phone call to support', re: /\b(?:call|contact|phone)\b[^.!\n]{0,40}\b(?:support|technician|helpline|help desk|microsoft|apple|windows|security team)\b[^\n]{0,40}(?:\+?\d[\d\s().-]{8,}\d)/i },
  { id: 'dont-close', label: 'tells the visitor not to close or restart', re: /\b(?:do not|don't|never)\s+(?:close|restart|shut down|turn off|ignore)\b[^.!\n]{0,30}\b(?:this|your) (?:window|page|browser|computer|pc|device)/i },
  { id: 'error-code', label: 'fake system error code', re: /\b(?:error|ref(?:erence)?)\s*(?:code|#|no\.?)\s*[:#]?\s*(?:0x[0-9a-f]{4,}|#?dw\d{3,}|[a-z]{2,4}\d{3,})/i },
  { id: 'defender', label: 'impersonates a security product alert', re: /\b(?:windows defender|microsoft defender|windows security|mcafee|norton|apple security)\s+(?:alert|warning|notification|has detected)/i },
];

/** Every scam pattern that matches `text`, with a 200-character excerpt. */
export function scamHits(text: string): { id: string; label: string; ev: string }[] {
  if (!text) return [];
  return SCAM_RULES.flatMap((r) => {
    const m = r.re.exec(text);
    return m ? [{ id: r.id, label: r.label, ev: `${r.label}: “${excerpt(text, m.index, m[0].length, 200)}”` }] : [];
  });
}
