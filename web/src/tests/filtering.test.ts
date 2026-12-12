// The search functions of the lists, tested in isolation.

import { describe, expect, it } from "vitest";
import type { RRset } from "$lib/api/types";

/** The same rule as in RecordTable.svelte. */
function filterRecords(records: RRset[], query: string): RRset[] {
  const needle = query.trim().toLowerCase();
  if (!needle) return records;

  return records.filter((rrset) =>
    rrset.relative.toLowerCase().includes(needle)
    || rrset.type.toLowerCase().includes(needle)
    || String(rrset.ttl).includes(needle)
    || rrset.contents.some((content) => content.toLowerCase().includes(needle)));
}

const records: RRset[] = [
  { name: "example.org.", relative: "@", type: "A", ttl: 300, contents: ["192.0.2.10"], disabled: false },
  { name: "www.example.org.", relative: "www", type: "CNAME", ttl: 3600, contents: ["example.org."], disabled: false },
  { name: "_dmarc.example.org.", relative: "_dmarc", type: "TXT", ttl: 3600, contents: ["v=DMARC1; p=none"], disabled: false },
];

describe("record search", () => {
  it("finds by the relative name", () => {
    expect(filterRecords(records, "www")).toHaveLength(1);
    expect(filterRecords(records, "_dmarc")).toHaveLength(1);
  });

  it("finds by the type, regardless of letter case", () => {
    expect(filterRecords(records, "cname")).toHaveLength(1);
    expect(filterRecords(records, "TXT")).toHaveLength(1);
  });

  it("finds by the content", () => {
    expect(filterRecords(records, "192.0.2.10")).toHaveLength(1);
    expect(filterRecords(records, "DMARC1")).toHaveLength(1);
  });

  it("shows everything for an empty input", () => {
    expect(filterRecords(records, "")).toHaveLength(3);
    expect(filterRecords(records, "   ")).toHaveLength(3);
  });

  it("without a match the list stays empty", () => {
    expect(filterRecords(records, "foobar")).toHaveLength(0);
  });
});
