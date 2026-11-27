/**
 * Brand assets (pure): the page's favicon (by SHA-256 of its bytes, or loaded from a brand's own servers) and logos or
 * sign-in scripts hot-linked from a brand's CDN, on a host the brand does not operate.
 */
import { BRANDS, isOfficial } from '../url';
import { registrableOf } from '../phishing/domains';
import { BRAND_FAVICONS } from './catalogue/favicons';
import { BRAND_ASSET_HOSTS, GENERIC_BRAND_HOSTS } from './catalogue/kits';
import { CREDENTIAL_GROUP, hostInList, safeUrl, sig, type PageContext } from './core';
import { featuresOf } from './features';
import type { UrlSignal } from '../types';

/** The brand whose identity-asset CDN or official domain serves this host, or null (generic hosting never counts). */
export function brandOfHost(host: string | null | undefined): string | null {
  if (!host || hostInList(host, GENERIC_BRAND_HOSTS)) return null;
  const asset = BRAND_ASSET_HOSTS.find((a) => hostInList(host, [a.host]));
  if (asset) return asset.brand;
  const r = registrableOf(host);
  if (!r) return null;
  return Object.keys(BRANDS).find((b) => BRANDS[b].includes(r)) ?? null;
}

/** The brand the page's favicon belongs to (exact hash, or served from the brand's servers), when the page is not that brand's. */
export function faviconBrandOf(ctx: PageContext, favicons: Readonly<Record<string, string>> = BRAND_FAVICONS): { brand: string; byHash: boolean } | null {
  const host = ctx.capture.finalHost;
  const fav = ctx.capture.favicon;
  if (!host || !fav) return null;
  const byHash = fav.sha256 && Object.prototype.hasOwnProperty.call(favicons, fav.sha256) ? favicons[fav.sha256] : null;
  const u = safeUrl(fav.url);
  // Google's favicon service (www.google.com/s2/favicons) serves anyone's icon: never a brand.
  const byHost = u && !/^\/s2\/favicons/.test(u.pathname) ? brandOfHost(u.hostname) : null;
  const brand = byHash ?? byHost;
  if (!brand || isOfficial(brand, host, registrableOf(host))) return null;
  return { brand, byHash: !!byHash };
}

export function faviconBrand(ctx: PageContext, favicons: Readonly<Record<string, string>> = BRAND_FAVICONS): UrlSignal[] {
  const hit = faviconBrandOf(ctx, favicons);
  if (!hit) return [];
  const host = ctx.capture.finalHost!;
  const fav = ctx.capture.favicon!;
  const reg = registrableOf(host);
  const { brand, byHash } = hit;
  const f = featuresOf(ctx);
  const credential = f.credential || f.card;
  const how = byHash ? 'exact favicon' : `favicon, loaded from ${brand}’s own servers`;
  const evidence = [fav.sha256 ? `favicon sha256 ${fav.sha256.slice(0, 16)}…` : '', fav.url ? `favicon URL: ${fav.url}` : '', `host: ${host}`];
  // `favicon-<x>`: next to a credential form; `favicon-only-<x>`: the icon alone (a lead, like a title-only brand mention).
  if (credential) return [sig(`favicon-${brand}`, 'high', byHash ? 'high' : 'medium', `The page uses ${brand}’s ${how} and asks for credentials, on ${host}`,
    `${brand} does not operate ${reg ?? host}. Copying the real icon makes the browser tab look like ${brand}; next to a credential form it is a strong sign of a cloned sign-in page.`, evidence, CREDENTIAL_GROUP)];
  return [sig(`favicon-only-${brand}`, byHash ? 'medium' : 'low', 'medium', `The page uses ${brand}’s ${how} on ${host}`,
    `${brand} does not operate ${reg ?? host}. Resellers and blogs rarely copy another organisation’s icon; on its own this is a lead, not proof.`, evidence)];
}

/** Logos and sign-in scripts hot-linked from a brand's own CDN, by a credential page the brand does not operate. */
export function hotlinkedBrandAssets(ctx: PageContext): UrlSignal[] {
  const host = ctx.capture.finalHost;
  const f = featuresOf(ctx);
  // Without a credential form this is ordinary embedding (share buttons, maps, widgets): report nothing.
  if (!host || !(f.credential || f.card)) return [];
  const reg = registrableOf(host);
  const byBrand = new Map<string, Set<string>>();
  const consider = (h: string | null) => {
    const asset = h ? BRAND_ASSET_HOSTS.find((a) => hostInList(h, [a.host])) : undefined;
    if (asset && h && !isOfficial(asset.brand, host, reg)) byBrand.set(asset.brand, (byBrand.get(asset.brand) ?? new Set()).add(h));
  };
  // Logo-sized images only: a 16-pixel "Continue with …" icon is not the brand's look.
  for (const i of ctx.capture.page?.images ?? []) if (i.width === null || i.height === null || i.width >= 48 || i.height >= 32) consider(i.host);
  for (const s of ctx.scripts) consider(s.host);
  if (!byBrand.size) return [];
  const [brand, hosts] = [...byBrand.entries()].sort((a, b) => b[1].size - a[1].size)[0];
  return [sig(`hotlink-${brand}`, 'medium', 'medium', `Credential page loads ${brand}’s own images or scripts (${[...hosts].slice(0, 3).join(', ')})`,
    'Phishing kits hot-link the real logo and style files so the copy looks exact. A sign-in page that is not the brand’s own rarely needs them.',
    [...hosts].map((h) => `loads from ${h}`), CREDENTIAL_GROUP)];
}
