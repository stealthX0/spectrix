/** First-match firewall rule simulator (used by templates to compute keys and by solvers to verify them). */
export interface FwRule { id: string; action: 'ALLOW' | 'DENY'; src: string; dst: string; port: string; proto: 'TCP' | 'UDP' | 'ANY'; note?: string }
export interface Flow { src: string; dst: string; port: number; proto: 'TCP' | 'UDP' }

const ipNum = (ip: string) => ip.split('.').reduce((n, o) => n * 256 + Number(o), 0);

export function inCidr(ip: string, cidr: string): boolean {
  if (cidr === 'ANY') return true;
  const [net, bitsStr] = cidr.split('/');
  const bits = bitsStr === undefined ? 32 : Number(bitsStr);
  if (bits === 0) return true;
  const mask = bits === 32 ? 0xffffffff : (~((1 << (32 - bits)) - 1)) >>> 0;
  return ((ipNum(ip) & mask) >>> 0) === ((ipNum(net) & mask) >>> 0);
}

export function portMatches(spec: string, port: number): boolean {
  if (spec === 'ANY') return true;
  return spec.split(',').some((p) => {
    const [a, b] = p.split('-').map(Number);
    return b === undefined ? port === a : port >= a && port <= b;
  });
}

export function ruleMatches(r: FwRule, f: Flow): boolean {
  return inCidr(f.src, r.src) && inCidr(f.dst, r.dst) && portMatches(r.port, f.port) && (r.proto === 'ANY' || r.proto === f.proto);
}

/** The first matching rule, or null (implicit default deny). */
export function firstMatch(rules: readonly FwRule[], f: Flow): FwRule | null {
  return rules.find((r) => ruleMatches(r, f)) ?? null;
}
export const allowed = (rules: readonly FwRule[], f: Flow) => firstMatch(rules, f)?.action === 'ALLOW';
