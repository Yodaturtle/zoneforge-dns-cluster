import { describe, expect, it } from "vitest";
import type { RRset } from "$lib/api/types";
import { denicSOAWarnings, parseSOA, RECOMMENDED_SOA } from "$features/zones/soa";

describe("SOA helpers", () => {
  it("parses the authoritative SOA RRset", () => {
    const records: RRset[] = [{
      name: "example.de.", relative: "@", type: "SOA", ttl: 3600, disabled: false,
      contents: ["ns1.example.de. hostmaster.example.de. 2026100101 3600 900 1209600 600"],
    }];
    expect(parseSOA(records)).toMatchObject({
      primary: "ns1.example.de",
      mailbox: "hostmaster@example.de",
      serial: "2026100101",
      ttl: 3600,
      refresh: 3600,
      retry: 900,
      expire: 1209600,
      negative_ttl: 600,
    });
  });

  it("accepts the recommended values for a .de zone without DENIC warnings", () => {
    expect(denicSOAWarnings("example.de", RECOMMENDED_SOA)).toEqual([]);
  });

  it("warns for the old 600-second Retry on a .de zone", () => {
    const warnings = denicSOAWarnings("example.de", { ...RECOMMENDED_SOA, retry: 600 });
    expect(warnings.some((entry) => entry.includes("900 to 28,800"))).toBe(true);
  });
});
