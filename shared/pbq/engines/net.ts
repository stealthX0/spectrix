/** Scan engine: Nmap normal and grepable output formatting and parsing. */
import { padRight } from '../text';

export interface Port { port: number; proto: 'tcp' | 'udp'; state: 'open' | 'filtered' | 'closed'; service: string; version: string; script?: string[] }
export interface ScanHost { name: string; ip: string; latency: string; ports: Port[]; notShown: number }

export function nmapNormal(hosts: readonly ScanHost[], cmd: string, total: number, secs: string): string[] {
  const out = [`# ${cmd}`];
  for (const h of hosts) {
    out.push(`Nmap scan report for ${h.name} (${h.ip})`, `Host is up (${h.latency}s latency).`, `Not shown: ${h.notShown} closed tcp ports (reset)`, 'PORT      STATE     SERVICE        VERSION');
    for (const p of h.ports) {
      out.push(`${padRight(`${p.port}/${p.proto}`, 10)}${padRight(p.state, 10)}${padRight(p.service, 15)}${p.version}`.trimEnd());
      for (const s of p.script ?? []) out.push(s);
    }
    out.push('');
  }
  out.push(`Nmap done: ${total} IP addresses (${hosts.length} hosts up) scanned in ${secs} seconds`);
  return out;
}

export function nmapGrepable(hosts: readonly ScanHost[]): string[] {
  return hosts.flatMap((h) => [
    `Host: ${h.ip} (${h.name})\tStatus: Up`,
    `Host: ${h.ip} (${h.name})\tPorts: ${h.ports.map((p) => `${p.port}/${p.state}/${p.proto}//${p.service}//${p.version}/`).join(', ')}\tIgnored State: closed (${h.notShown})`,
  ]);
}

/** Parses Nmap normal output back into hosts (used by solvers). */
export function parseNmapNormal(lines: readonly string[]): ScanHost[] {
  const out: ScanHost[] = [];
  let cur: ScanHost | null = null;
  for (const l of lines) {
    let m = /^Nmap scan report for (\S+) \((\S+)\)$/.exec(l);
    if (m) { cur = { name: m[1], ip: m[2], latency: '', ports: [], notShown: 0 }; out.push(cur); continue; }
    m = /^(\d+)\/(tcp|udp)\s+(open|filtered|closed)\s+(\S+)\s*(.*)$/.exec(l);
    if (m && cur) { cur.ports.push({ port: Number(m[1]), proto: m[2] as Port['proto'], state: m[3] as Port['state'], service: m[4], version: m[5] }); continue; }
    if (l.startsWith('|') && cur?.ports.length) (cur.ports[cur.ports.length - 1].script ??= []).push(l);
  }
  return out;
}
export function parseNmapGrepable(lines: readonly string[]): ScanHost[] {
  return lines.flatMap((l) => {
    const m = /^Host: (\S+) \((\S*)\)\tPorts: (.*?)\tIgnored/.exec(l);
    if (!m) return [];
    const ports = m[3].split(', ').map((p) => { const [port, state, proto, , service, , version] = p.split('/'); return { port: Number(port), proto: proto as Port['proto'], state: state as Port['state'], service, version }; });
    return [{ name: m[2], ip: m[1], latency: '', ports, notShown: 0 }];
  });
}
