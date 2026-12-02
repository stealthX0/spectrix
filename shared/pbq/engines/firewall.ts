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

/* ---------- rule-table text and edits (shared by templates and solvers) ---------- */

export const RULE_HEAD = ['#', 'Action', 'Source', 'Destination', 'Port', 'Proto', 'Comment'];
export const ruleRow = (r: FwRule) => [r.id, r.action, r.src, r.dst, r.port, r.proto, r.note ?? ''];
export function parseRuleRow(c: string[]): FwRule | null {
  if (c.length < 6 || !/^\d+$/.test(c[0]) || (c[1] !== 'ALLOW' && c[1] !== 'DENY')) return null;
  return { id: c[0], action: c[1], src: c[2], dst: c[3], port: c[4], proto: c[5] as FwRule['proto'], note: c[6] };
}

export type FwEdit =
  | { op: 'move-below'; id: string; below: string }
  | { op: 'delete'; id: string }
  | { op: 'change'; id: string; rule: Omit<FwRule, 'id' | 'note'> }
  | { op: 'insert-top'; rule: Omit<FwRule, 'id' | 'note'> }
  | { op: 'insert-end'; rule: Omit<FwRule, 'id' | 'note'> };

const spec = (r: Omit<FwRule, 'id' | 'note'>) => `${r.action} ${r.src} → ${r.dst} port ${r.port} ${r.proto}`;
export function editText(e: FwEdit): string {
  switch (e.op) {
    case 'move-below': return `Move rule ${e.id} below rule ${e.below}`;
    case 'delete': return `Delete rule ${e.id}`;
    case 'change': return `Change rule ${e.id} to ${spec(e.rule)}`;
    case 'insert-top': return `Insert at the top: ${spec(e.rule)}`;
    case 'insert-end': return `Add after the last rule: ${spec(e.rule)}`;
  }
}
const SPEC_RE = /(ALLOW|DENY) (\S+) → (\S+) port (\S+) (TCP|UDP|ANY)$/;
export function parseEdit(text: string): FwEdit | null {
  let m = /^Move rule (\d+) below rule (\d+)$/.exec(text);
  if (m) return { op: 'move-below', id: m[1], below: m[2] };
  m = /^Delete rule (\d+)$/.exec(text);
  if (m) return { op: 'delete', id: m[1] };
  const s = SPEC_RE.exec(text);
  const rule = s ? { action: s[1] as FwRule['action'], src: s[2], dst: s[3], port: s[4], proto: s[5] as FwRule['proto'] } : null;
  if (!rule) return null;
  m = /^Change rule (\d+) to /.exec(text);
  if (m) return { op: 'change', id: m[1], rule };
  if (text.startsWith('Insert at the top: ')) return { op: 'insert-top', rule };
  if (text.startsWith('Add after the last rule: ')) return { op: 'insert-end', rule };
  return null;
}
export function applyEdit(rules: readonly FwRule[], e: FwEdit): FwRule[] {
  const out = rules.map((r) => ({ ...r }));
  const idx = (id: string) => out.findIndex((r) => r.id === id);
  switch (e.op) {
    case 'move-below': { const i = idx(e.id); const [r] = out.splice(i, 1); out.splice(idx(e.below) + 1, 0, r); return out; }
    case 'delete': return out.filter((r) => r.id !== e.id);
    case 'change': return out.map((r) => (r.id === e.id ? { ...r, ...e.rule } : r));
    case 'insert-top': return [{ id: 'new', ...e.rule }, ...out];
    case 'insert-end': return [...out, { id: 'new', ...e.rule }];
  }
}
export interface FlowReq { flow: Flow; allow: boolean; label: string }
export const meetsAll = (rules: readonly FwRule[], reqs: readonly FlowReq[]) => reqs.every((q) => allowed(rules, q.flow) === q.allow);

/** "ALLOW|DENY 10.0.0.5 -> 10.0.1.9 TCP/1433 (label)" requirement lines. */
export const reqText = (q: FlowReq) => `${q.allow ? 'MUST ALLOW' : 'MUST BLOCK'}  ${q.flow.src} -> ${q.flow.dst} ${q.flow.proto}/${q.flow.port}  (${q.label})`;
export function parseReq(line: string): FlowReq | null {
  const m = /^(MUST ALLOW|MUST BLOCK)\s+(\S+) -> (\S+) (TCP|UDP)\/(\d+)\s+\((.*)\)$/.exec(line.trim());
  return m ? { allow: m[1] === 'MUST ALLOW', flow: { src: m[2], dst: m[3], proto: m[4] as Flow['proto'], port: Number(m[5]) }, label: m[6] } : null;
}
