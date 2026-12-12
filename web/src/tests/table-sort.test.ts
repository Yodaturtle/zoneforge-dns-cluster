import { describe, expect, it } from "vitest";
import { sortRows, type SortValue } from "$lib/table/sort";

interface Row { name: string; count: number; seen?: string }

const rows: Row[] = [
  { name: "zone10.example.org", count: 3, seen: "2026-01-02" },
  { name: "zone2.example.org", count: 10 },
  { name: "Alpha.example.org", count: 3, seen: "2026-01-01" },
];

describe("sorting of tables", () => {
  const values: Record<string, (row: Row) => SortValue> = { name: (r) => r.name, count: (r) => r.count, seen: (r) => r.seen };
  // Mirrors the column toggle of TableSort.
  const sort = {
    key: "",
    ascending: true,
    toggle(key: string) {
      if (this.key === key) this.ascending = !this.ascending;
      else { this.key = key; this.ascending = true; }
    },
    apply(list: Row[]) { return sortRows(list, values[this.key], this.ascending); },
  };

  it("leaves the order unchanged without a chosen column", () => {
    expect(sort.apply(rows)).toEqual(rows);
  });

  it("sorts names naturally and ignoring letter case", () => {
    sort.toggle("name");
    expect(sort.apply(rows).map((r) => r.name)).toEqual(["Alpha.example.org", "zone2.example.org", "zone10.example.org"]);
    sort.toggle("name");
    expect(sort.apply(rows)[0].name).toBe("zone10.example.org");
  });

  it("sorts numbers as numbers and keeps ties stable", () => {
    sort.toggle("count");
    expect(sort.apply(rows).map((r) => r.name)).toEqual(["zone10.example.org", "Alpha.example.org", "zone2.example.org"]);
  });

  it("always puts empty values last", () => {
    sort.toggle("seen");
    expect(sort.apply(rows).at(-1)?.name).toBe("zone2.example.org");
    sort.toggle("seen");
    expect(sort.apply(rows).at(-1)?.name).toBe("zone2.example.org");
  });
});
