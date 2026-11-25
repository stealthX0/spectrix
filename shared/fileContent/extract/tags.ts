/** `eachTag` from the shared linear-time HTML helpers, with parsed (lower-cased) attributes handed to the callback. */
import { eachTag, parseAttrs } from '../../phishing/html';

/** Calls fn(tagName, attrs, start, end) for each opening tag in `names`; true when more than `cap` tags were skipped. */
export function eachTagSafe(src: string, names: readonly string[], cap: number, fn: (tag: string, attrs: Record<string, string>, start: number, end: number) => void): boolean {
  const escaped = names.map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  return eachTag(src, escaped, cap, (name, attrText, start, end) => fn(name, parseAttrs(attrText), start, end));
}
