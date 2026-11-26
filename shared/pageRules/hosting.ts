/** Free hosting and developer platforms (pure): a credential, card or recovery-phrase form on a page anyone can publish. */
import { FREE_HOSTS, PATH_TENANT_HOSTS } from './catalogue/kits';
import { CREDENTIAL_GROUP, sig, type PageContext } from './core';
import { featuresOf, sensitivePage } from './features';
import type { UrlSignal } from '../types';

/** The platform a host is a customer page of (a subdomain, never the platform's own host), or a path-tenant host itself. */
export function freePlatformOf(host: string | null): string | null {
  if (!host) return null;
  const h = host.toLowerCase().replace(/\.$/, '');
  const path = PATH_TENANT_HOSTS.find((p) => h === p);
  if (path) return path;
  return FREE_HOSTS.find((p) => h.endsWith(`.${p}`) && h !== `www.${p}`) ?? null;
}

export function freeHostLogin(ctx: PageContext): UrlSignal[] {
  const host = ctx.capture.finalHost;
  const platform = freePlatformOf(host);
  if (!platform || !sensitivePage(featuresOf(ctx))) return [];
  return [sig('free-host-login', 'medium', 'high', `Credential form on a free hosting or developer platform (${platform})`,
    `Anyone can publish on ${platform} in minutes and for free, so kits are hosted there to borrow its reputation and TLS certificate. Real banks, mail providers and SaaS sign-ins do not live on a shared platform page.`,
    [`host: ${host}`], CREDENTIAL_GROUP)];
}
