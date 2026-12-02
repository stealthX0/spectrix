/** UTC-only time helpers. Base dates come from the rng (never the real clock). */
import type { Rng } from '../rng';

const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const p2 = (n: number) => String(n).padStart(2, '0');

/** A weekday working-hours base time in 2025, from the rng. */
export function drawBaseTime(rng: Rng): number {
  const month = rng.int(0, 11);
  const day = rng.int(1, 26);
  let t = Date.UTC(2025, month, day, rng.int(8, 15), rng.int(0, 59), rng.int(0, 59));
  const dow = new Date(t).getUTCDay();
  if (dow === 0) t += 86_400_000;
  if (dow === 6) t += 2 * 86_400_000;
  return t;
}

const parts = (t: number, offsetMin = 0) => {
  const d = new Date(t + offsetMin * 60_000);
  return { y: d.getUTCFullYear(), mo: d.getUTCMonth(), d: d.getUTCDate(), h: d.getUTCHours(), mi: d.getUTCMinutes(), s: d.getUTCSeconds() };
};
const offsetText = (m: number, colon = true) => {
  const sign = m < 0 ? '-' : '+';
  const a = Math.abs(m);
  return `${sign}${p2(Math.floor(a / 60))}${colon ? ':' : ''}${p2(a % 60)}`;
};

/** 2025-03-14T09:12:33Z, or with an offset: 2025-03-14T11:12:33+02:00 (same instant). */
export function iso(t: number, offsetMin = 0): string {
  const x = parts(t, offsetMin);
  return `${x.y}-${p2(x.mo + 1)}-${p2(x.d)}T${p2(x.h)}:${p2(x.mi)}:${p2(x.s)}${offsetMin ? offsetText(offsetMin) : 'Z'}`;
}
/** 2025-03-14 09:12:33 (UTC implied by the exhibit title). */
export function dt(t: number, offsetMin = 0): string {
  const x = parts(t, offsetMin);
  return `${x.y}-${p2(x.mo + 1)}-${p2(x.d)} ${p2(x.h)}:${p2(x.mi)}:${p2(x.s)}`;
}
export function hms(t: number): string { const x = parts(t); return `${p2(x.h)}:${p2(x.mi)}:${p2(x.s)}`; }
/** syslog / auth.log: "Mar  4 09:12:33" (day space-padded). */
export function syslog(t: number, offsetMin = 0): string {
  const x = parts(t, offsetMin);
  return `${MON[x.mo]} ${String(x.d).padStart(2, ' ')} ${p2(x.h)}:${p2(x.mi)}:${p2(x.s)}`;
}
/** Apache/nginx combined: "14/Mar/2025:09:12:33 +0000". */
export function clf(t: number, offsetMin = 0): string {
  const x = parts(t, offsetMin);
  return `${p2(x.d)}/${MON[x.mo]}/${x.y}:${p2(x.h)}:${p2(x.mi)}:${p2(x.s)} ${offsetText(offsetMin, false)}`;
}
/** Date only: 2025-03-14. */
export function day(t: number): string { const x = parts(t); return `${x.y}-${p2(x.mo + 1)}-${p2(x.d)}`; }
/** RFC 5322 date: "Fri, 14 Mar 2025 09:12:33 +0000". */
export function rfc5322(t: number, offsetMin = 0): string {
  const x = parts(t, offsetMin);
  const dow = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'][new Date(t + offsetMin * 60_000).getUTCDay()];
  return `${dow}, ${x.d} ${MON[x.mo]} ${x.y} ${p2(x.h)}:${p2(x.mi)}:${p2(x.s)} ${offsetText(offsetMin, false)}`;
}

/** Parsers used by solvers and tests (inverse of the formatters above). */
export function parseIso(s: string): number | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(Z|[+-]\d{2}:\d{2})?$/.exec(s);
  if (!m) return null;
  let t = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
  if (m[7] && m[7] !== 'Z') {
    const sign = m[7][0] === '-' ? -1 : 1;
    t -= sign * (Number(m[7].slice(1, 3)) * 60 + Number(m[7].slice(4, 6))) * 60_000;
  }
  return t;
}
export function parseClf(s: string): number | null {
  const m = /^(\d{2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$/.exec(s);
  if (!m) return null;
  const mo = MON.indexOf(m[2]);
  if (mo < 0) return null;
  const off = (m[7] === '-' ? -1 : 1) * (Number(m[8]) * 60 + Number(m[9]));
  return Date.UTC(+m[3], mo, +m[1], +m[4], +m[5], +m[6]) - off * 60_000;
}
/** Seconds with jitter: base +/- jitter, never below 1. */
export const jitter = (rng: Rng, base: number, j: number) => Math.max(1, base + rng.int(-j, j));
export const MIN = 60_000;
export const SEC = 1000;
