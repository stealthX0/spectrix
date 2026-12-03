/** PRACTICE-only quick reference: Windows event IDs, CVSS v3.1 base metric values and the ATT&CK tactic order. Pure data. */
import { TACTICS } from './constants/attack';
import { EVENTS, LOGON_TYPES } from './constants/windows';

export interface RefSection { id: string; title: string; rows: [string, string][]; note?: string }

export const QUICK_REF: readonly RefSection[] = [
  { id: 'events', title: 'Windows event IDs', rows: EVENTS.map((e) => [`${e.log} ${e.id}`, e.name] as [string, string]), note: `Logon types: ${Object.entries(LOGON_TYPES).map(([k, v]) => `${k} = ${v}`).join(', ')}.` },
  { id: 'cvss', title: 'CVSS v3.1 base metrics', rows: [
    ['Attack Vector (AV)', 'N Network · A Adjacent · L Local · P Physical'],
    ['Attack Complexity (AC)', 'L Low · H High'],
    ['Privileges Required (PR)', 'N None · L Low · H High'],
    ['User Interaction (UI)', 'N None · R Required'],
    ['Scope (S)', 'U Unchanged · C Changed'],
    ['Confidentiality, Integrity, Availability (C, I, A)', 'H High · L Low · N None'],
    ['Severity ratings', 'None 0.0 · Low 0.1-3.9 · Medium 4.0-6.9 · High 7.0-8.9 · Critical 9.0-10.0'],
  ] },
  { id: 'attack', title: 'MITRE ATT&CK Enterprise tactic order', rows: TACTICS.map((t, i) => [`${i + 1}. ${t.id}`, t.name] as [string, string]),
    note: 'Names as in ATT&CK v20.1. CS0-003-era study material calls TA0005 Defense Evasion and has no TA0112: v20 renamed TA0005 to Stealth and split off Defense Impairment. ATT&CK is revised regularly; check attack.mitre.org for the current names.' },
];

/** Rows whose label or text contain the query (case-insensitive); sections with no match are dropped. */
export function filterRef(q: string, sections: readonly RefSection[] = QUICK_REF): RefSection[] {
  const s = q.trim().toLowerCase();
  if (!s) return [...sections];
  return sections.map((x) => ({ ...x, rows: x.rows.filter(([a, b]) => `${a} ${b}`.toLowerCase().includes(s)) })).filter((x) => x.rows.length > 0);
}
