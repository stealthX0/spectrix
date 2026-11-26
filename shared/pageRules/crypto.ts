/**
 * Crypto rules (pure): wallet drainers, recovery-phrase harvesting and in-browser miners. Wallet APIs alone are what
 * every real dApp uses, so they are context (low at most); a finding grows only when independent facts agree.
 */
import { registrableOf } from '../phishing/domains';
import { CRYPTO_BRANDS } from './catalogue/crypto';
import { langNote } from './catalogue/lexicon';
import { CREDENTIAL_GROUP, hostInList, sig, type PageContext } from './core';
import { featuresOf } from './features';
import type { ApiTag } from './scriptApis';
import type { UrlSeverity, UrlSignal } from '../types';

const words = (s: string): string => ` ${s.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim()} `;

/** A crypto brand the page presents itself as (title, site name, first headings) on a host that brand does not operate. */
export function cryptoBrandOf(ctx: PageContext): string | null {
  const host = ctx.capture.finalHost;
  if (!host) return null;
  const siteName = ctx.capture.meta.find((m) => m.name === 'og:site_name' || m.name === 'application-name')?.content ?? '';
  const head = words(`${ctx.capture.title} ${siteName} ${(ctx.capture.page?.headings ?? []).slice(0, 3).join(' ')}`);
  const reg = registrableOf(host);
  for (const [brand, domains] of Object.entries(CRYPTO_BRANDS)) {
    if (!head.includes(` ${brand} `)) continue;
    if (hostInList(host, domains) || (reg && domains.includes(reg))) continue;
    return brand;
  }
  return null;
}

export const TAKE_TAGS: readonly ApiTag[] = ['wallet-approval', 'wallet-permit', 'wallet-sign', 'solana-sign'];

export function walletDrainer(ctx: PageContext): UrlSignal[] {
  const f = featuresOf(ctx);
  const connect = f.has('wallet-connect') || f.has('solana-sign');
  const take = TAKE_TAGS.filter((t) => f.has(t));
  if (!connect && !take.length) return [];
  const claim = f.lex.claim;
  const named = f.has('drainer-name');
  const brand = cryptoBrandOf(ctx);
  const strong = [take.length > 0, !!claim, named, !!brand].filter(Boolean).length;
  // A real dApp connects and asks for approvals too: wallet APIs alone are context, never a finding above low.
  const sev: UrlSeverity = strong >= 3 ? 'high' : strong === 2 && (claim || named || brand) ? 'medium' : 'low';
  return [sig('wallet-drainer', sev, strong >= 3 ? 'high' : 'medium', `Wallet connection ${take.length ? 'that requests token approvals or signatures' : 'prompt'}${claim ? ' behind an airdrop or claim lure' : ''}${brand ? `, presented as ${brand}` : ''}`,
    'Drainer kits ask the visitor to connect a wallet and then sign an unlimited approval, a Permit2 or a marketplace order that hands every token to the attacker. The page never needs the seed phrase to empty the wallet. Real dApps use the same wallet APIs, so on their own they are only context.',
    [`APIs: ${[connect && 'wallet connect', ...take].filter(Boolean).join(', ')}`, claim ? `wording${langNote(claim)}: ${claim.text}` : '', named ? `${f.apis.find((a) => a.tag === 'drainer-name')!.label} names a drainer` : '', brand ? `presents itself as ${brand} on ${ctx.capture.finalHost}` : ''])];
}

export function seedHarvest(ctx: PageContext): UrlSignal[] {
  const f = featuresOf(ctx);
  const seed = f.lex.seed;
  if (!f.seedInputs && !(seed && f.credential)) return [];
  return [sig('seed-harvest', 'high', f.seedInputs >= 12 ? 'high' : 'medium', 'Page asks for a wallet recovery (seed) phrase',
    'No wallet, exchange or support desk ever asks for the recovery phrase on a web page: whoever has it owns the wallet.',
    [f.seedInputs ? `${f.seedInputs} recovery-word fields` : '', seed ? `wording${langNote(seed)}: ${seed.text}` : '', f.has('seed-wordlist') ? 'script embeds the BIP-39 word list' : ''], CREDENTIAL_GROUP)];
}

export function cryptominer(ctx: PageContext): UrlSignal[] {
  const f = featuresOf(ctx);
  const miner = f.apis.find((a) => a.tag === 'miner');
  if (!miner) return [];
  const ws = [...new Set(ctx.capture.requests.filter((r) => r.type === 'websocket').map((r) => r.host))];
  return [sig('cryptominer', 'medium', 'high', 'In-browser cryptocurrency miner',
    'The page runs mining code that uses the visitor’s CPU without asking; on compromised sites it is often injected next to other malware.',
    [`${miner.label} carries miner code`, ...ws.slice(0, 3).map((h) => `WebSocket to ${h}`)])];
}
