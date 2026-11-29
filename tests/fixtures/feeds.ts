/** Mocks for the threat-feed hub and ThreatFox: small public lists and a "no result" ThreatFox, overridable per test. */
import { jsonRes, type Handler } from '../helpers';

export interface FeedFixture {
  feodo?: string[]; drop?: string[]; tor?: string[]; phishdb?: string[]; m365?: string[];
  threatfox?: (body: Record<string, unknown>) => Response;
  /** Hosts that answer HTTP 503 instead of their list. */
  down?: string[];
}

export function feedWorld(f: FeedFixture = {}): Handler {
  return (u, init) => {
    if ((f.down ?? []).includes(u.hostname)) return new Response('', { status: 503 });
    if (u.hostname === 'feodotracker.abuse.ch') return jsonRes((f.feodo ?? ['45.33.32.200']).map((ip) => ({ ip_address: ip, port: 443, status: 'online', malware: 'QakBot' })));
    if (u.hostname === 'www.spamhaus.org') return new Response([...(f.drop ?? ['192.0.2.128/25']).map((cidr, i) => JSON.stringify({ cidr, sblid: `SBL${i}`, rir: 'ripencc' })), JSON.stringify({ type: 'metadata', timestamp: 1 })].join('\n'));
    if (u.hostname === 'check.torproject.org') return new Response((f.tor ?? ['45.33.32.201']).join('\n'));
    if (u.hostname === 'phish.co.za') return new Response((f.phishdb ?? ['listed-phish.example']).join('\n'));
    if (u.hostname === 'endpoints.office.com') return jsonRes([{ id: 1, serviceArea: 'Exchange', ips: f.m365 ?? ['40.92.0.0/15', '2a01:111:f400::/48'] }]);
    if (u.hostname === 'threatfox-api.abuse.ch') {
      const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
      return f.threatfox ? f.threatfox(body) : jsonRes({ query_status: 'no_result' });
    }
    return undefined;
  };
}
