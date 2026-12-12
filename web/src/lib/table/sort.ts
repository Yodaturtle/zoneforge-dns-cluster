// Ordering of table rows by a column value.

export type SortValue = string | number | boolean | null | undefined;

const collator = new Intl.Collator("en", { numeric: true, sensitivity: "base" });

/** Empty values always come last; equal values keep their order. */
export function sortRows<Row>(rows: Row[], value: ((row: Row) => SortValue) | undefined, ascending: boolean): Row[] {
  if (!value) return rows;
  const direction = ascending ? 1 : -1;
  return rows
    .map((row, index) => ({ row, index, sortValue: value(row) }))
    .sort((a, b) => {
      const emptyA = isEmpty(a.sortValue);
      const emptyB = isEmpty(b.sortValue);
      if (emptyA || emptyB) return emptyA === emptyB ? a.index - b.index : emptyA ? 1 : -1;
      const result = compare(a.sortValue, b.sortValue);
      return result !== 0 ? direction * result : a.index - b.index;
    })
    .map((entry) => entry.row);
}

function isEmpty(value: SortValue): boolean {
  return value === null || value === undefined || value === "";
}

function compare(a: SortValue, b: SortValue): number {
  if (typeof a === "number" && typeof b === "number") return a - b;
  if (typeof a === "boolean" && typeof b === "boolean") return a === b ? 0 : a ? -1 : 1;
  return collator.compare(String(a), String(b));
}

/** Status columns sort by urgency: critical first. */
export function toneRank(tone: string | undefined): number {
  return { critical: 0, warn: 1, neutral: 2, ok: 3 }[tone ?? ""] ?? 2;
}
