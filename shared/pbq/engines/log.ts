/** Log engine: line formatters for real formats (auth.log, combined log, iptables) and generic SIEM tables. */
import { padRight } from '../text';
import { clf, dt, iso, syslog } from './time';

export interface Ev { t: number; seq: number; [k: string]: unknown }

/** Total-order sort by time, then insertion sequence. */
export const byTime = <T extends { t: number; seq: number }>(a: T, b: T) => a.t - b.t || a.seq - b.seq;

/** Linux auth.log (sshd). */
export function sshLine(t: number, host: string, pid: number, ok: boolean, user: string, ip: string, port: number, method: 'password' | 'publickey' = 'password', offsetMin = 0): string {
  return `${syslog(t, offsetMin)} ${host} sshd[${pid}]: ${ok ? 'Accepted' : 'Failed'} ${method} for ${user} from ${ip} port ${port} ssh2`;
}
export function sudoLine(t: number, host: string, user: string, cmd: string, offsetMin = 0): string {
  return `${syslog(t, offsetMin)} ${host} sudo: ${padRight(user, 8)} : TTY=pts/1 ; PWD=/home/${user} ; USER=root ; COMMAND=${cmd}`;
}

/** Apache/nginx combined log format. */
export function combinedLine(ip: string, t: number, method: string, path: string, status: number, size: number | string, ua: string, offsetMin = 0, referer = '-'): string {
  return `${ip} - - [${clf(t, offsetMin)}] "${method} ${path} HTTP/1.1" ${status} ${size} "${referer}" "${ua}"`;
}

/** iptables LOG target line (kernel log). */
/** A netfilter LOG line for forwarded traffic: it arrives on `inIf` and would leave on `outIf` (the FORWARD chain). */
export function iptablesLine(t: number, host: string, prefix: string, src: string, dst: string, proto: 'TCP' | 'UDP', spt: number, dpt: number, ttl = 64, inIf = 'eth0', outIf = 'eth1'): string {
  return `${syslog(t)} ${host} kernel: ${prefix} IN=${inIf} OUT=${outIf} SRC=${src} DST=${dst} LEN=60 TTL=${ttl} PROTO=${proto} SPT=${spt} DPT=${dpt}${proto === 'TCP' ? ' SYN' : ''}`;
}

export type TimeStyle = 'dt' | 'iso';
export const stamp = (t: number, style: TimeStyle, offsetMin = 0) => (style === 'iso' ? iso(t, offsetMin) : dt(t, offsetMin));

/** Splits a generic SIEM table row (2+ spaces between columns). */
export const cells = (line: string) => line.trim().split(/\s{2,}/);
