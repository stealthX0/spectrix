/**
 * Split items (e.g. findings in severity order) into two independently stacked columns. Each item goes to the column that
 * is currently shorter, so the columns end at about the same height and a tall card never leaves a hole beside a short one,
 * which a row-based grid does. Within each column the input order is kept.
 */
export function balanceColumns<T>(items: T[], height: (item: T) => number): [T[], T[]] {
  const cols: [T[], T[]] = [[], []];
  const h = [0, 0];
  for (const item of items) {
    const c = h[1] < h[0] ? 1 : 0;
    cols[c].push(item);
    h[c] += height(item) + 1; // + the gap between cards
  }
  return cols;
}
