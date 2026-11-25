/** Entry names inside archives are attacker-controlled: flag the hazards and make them safe to display. */

const BIDI = /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;

export type NameHazard = 'path-traversal' | 'absolute-path' | 'backslash' | 'control-char' | 'bidi-override' | 'overlong' | 'duplicate';

export const HAZARD_LABEL: Record<NameHazard, string> = {
  'path-traversal': 'path traversal (../)', 'absolute-path': 'absolute path', backslash: 'backslash separator',
  'control-char': 'control characters', 'bidi-override': 'bidirectional override', overlong: 'overlong name', duplicate: 'duplicate name',
};

export function nameHazards(name: string): NameHazard[] {
  const out: NameHazard[] = [];
  const segs = name.split(/[\\/]/);
  if (segs.includes('..')) out.push('path-traversal');
  if (/^(?:[\\/]|[a-z]:|\\\\)/i.test(name)) out.push('absolute-path');
  if (name.includes('\\')) out.push('backslash');
  if (CONTROL.test(name)) out.push('control-char');
  if (BIDI.test(name)) out.push('bidi-override');
  if (name.length > 255) out.push('overlong');
  return out;
}

/** Control and bidirectional characters become visible <U+XXXX> markers; the result is plain text, never markup. */
export function safeName(name: string, max = 200): string {
  let out = '';
  for (const ch of name) {
    const cp = ch.codePointAt(0)!;
    out += CONTROL.test(ch) || BIDI.test(ch) ? `<U+${cp.toString(16).toUpperCase().padStart(4, '0')}>` : ch;
    if (out.length > max) return `${out.slice(0, max)}…`;
  }
  return out;
}

export const baseOf = (name: string): string => name.split(/[\\/]/).pop() ?? name;
export const extOf = (name: string): string | null => {
  const b = baseOf(name);
  const i = b.lastIndexOf('.');
  return i > 0 && i < b.length - 1 ? b.slice(i + 1).toLowerCase() : null;
};
