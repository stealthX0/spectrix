/** Email engine: RFC 5322-style header blocks with a Received chain and Authentication-Results. */
import { rfc5322 } from './time';

export interface Hop { fromName: string; fromIp: string; by: string; t: number; offsetMin: number; id: string; proto: 'SMTP' | 'ESMTPS' | 'ESMTPSA' }
export interface AuthResults { server: string; spf: 'pass' | 'fail' | 'softfail' | 'none'; spfIp: string; mailfrom: string; dkim: 'pass' | 'fail' | 'none'; dkimDomain?: string; dmarc: 'pass' | 'fail'; policy: 'reject' | 'quarantine' | 'none'; headerFrom: string }

export const receivedLine = (h: Hop) => `Received: from ${h.fromName} (${h.fromName === `[${h.fromIp}]` ? 'unknown' : h.fromName} [${h.fromIp}]) by ${h.by} with ${h.proto} id ${h.id}; ${rfc5322(h.t, h.offsetMin)}`;

export function authResultsLine(a: AuthResults): string {
  const dkim = a.dkim === 'none' ? 'dkim=none (message not signed)' : `dkim=${a.dkim} header.d=${a.dkimDomain}`;
  return `Authentication-Results: ${a.server}; spf=${a.spf} (sender IP is ${a.spfIp}) smtp.mailfrom=${a.mailfrom}; ${dkim}; dmarc=${a.dmarc} (p=${a.policy}) header.from=${a.headerFrom}`;
}

export function parseAuthResults(line: string): AuthResults | null {
  const m = /^Authentication-Results: (\S+); spf=(\w+) \(sender IP is (\S+)\) smtp\.mailfrom=(\S+); dkim=(\w+)(?: header\.d=(\S+)| \(message not signed\)); dmarc=(\w+) \(p=(\w+)\) header\.from=(\S+)$/.exec(line);
  if (!m) return null;
  return { server: m[1], spf: m[2] as AuthResults['spf'], spfIp: m[3], mailfrom: m[4], dkim: m[5] as AuthResults['dkim'], dkimDomain: m[6], dmarc: m[7] as AuthResults['dmarc'], policy: m[8] as AuthResults['policy'], headerFrom: m[9] };
}

/** Relaxed alignment: same organizational domain (last two labels). */
export const orgDomain = (d: string) => d.toLowerCase().split('.').slice(-2).join('.');
export const aligned = (a: string, b: string) => orgDomain(a) === orgDomain(b);
export const dmarcPass = (a: Pick<AuthResults, 'spf' | 'mailfrom' | 'dkim' | 'dkimDomain' | 'headerFrom'>) =>
  (a.spf === 'pass' && aligned(a.mailfrom, a.headerFrom)) || (a.dkim === 'pass' && !!a.dkimDomain && aligned(a.dkimDomain, a.headerFrom));
