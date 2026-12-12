import { describe, expect, it } from "vitest";
import type { RecordValueTemplate } from "$lib/api/types";
import {
  companionValues, isIPv4, isIPv6, matchingNames, systemName,
} from "$features/zones/value-templates";

function template(name: string, type: string, value: string): RecordValueTemplate {
  return { id: `${type}-${name}`, name, type, value, source: "local", read_only: false };
}

const v4 = [
  template("Webserver", "A", "192.0.2.10"),
  template("Mailserver IPv4", "A", "192.0.2.20"),
  template("Only v4", "A", "192.0.2.30"),
  template("Webserver alias", "A", "192.0.2.10"),
];
const v6 = [
  template("Webserver", "AAAA", "2001:db8::10"),
  template("Mailserver IPv6", "AAAA", "2001:DB8::20"),
  template("Other system", "AAAA", "2001:db8::99"),
];

describe("name for an address", () => {
  it("appears only on a complete match", () => {
    expect(matchingNames(v4, "192.0.2.20")).toEqual(["Mailserver IPv4"]);
    expect(matchingNames(v4, "192.0.2.2")).toEqual([]);
    expect(matchingNames(v4, "192.0.2.200")).toEqual([]);
    expect(matchingNames(v4, "")).toEqual([]);
  });

  it("ignores whitespace at the edges and the spelling of IPv6 digits", () => {
    expect(matchingNames(v4, " 192.0.2.20 ")).toEqual(["Mailserver IPv4"]);
    expect(matchingNames(v6, "2001:db8::20")).toEqual(["Mailserver IPv6"]);
  });

  it("names all names when several systems carry the same address", () => {
    expect(matchingNames(v4, "192.0.2.10")).toEqual(["Webserver", "Webserver alias"]);
  });
});

describe("core of a system name", () => {
  it("leaves out hints at IP version and record type", () => {
    for (const name of ["Webserver", "webserver IPv4", "Webserver (v6)", "Webserver-AAAA", "Webserver A", "IPv6 Webserver"]) {
      expect(systemName(name)).toBe("webserver");
    }
    expect(systemName("Data Centre B")).toBe("data centre b");
    expect(systemName("IPv4")).toBe("");
  });
});

describe("counterpart in the other IP version", () => {
  it("is found through the same name", () => {
    expect(companionValues(["192.0.2.10"], v4, v6)).toEqual(["2001:db8::10"]);
  });

  it("is also found when the names mention the IP version", () => {
    expect(companionValues(["192.0.2.20"], v4, v6)).toEqual(["2001:DB8::20"]);
  });

  it("stays empty when the address is not stored or has no counterpart", () => {
    expect(companionValues(["198.51.100.1"], v4, v6)).toEqual([]);
    expect(companionValues(["192.0.2.30"], v4, v6)).toEqual([]);
    expect(companionValues([""], v4, v6)).toEqual([]);
  });

  it("returns one counterpart per value and none twice", () => {
    expect(companionValues(["192.0.2.10", "192.0.2.20", "192.0.2.10"], v4, v6))
      .toEqual(["2001:db8::10", "2001:DB8::20"]);
  });

  it("works in both directions", () => {
    expect(companionValues(["2001:db8::10"], v6, v4)).toEqual(["192.0.2.10"]);
  });
});

describe("address check before saving", () => {
  it("recognises IPv4 addresses", () => {
    expect(isIPv4("192.0.2.10")).toBe(true);
    expect(isIPv4(" 192.0.2.10 ")).toBe(true);
    for (const bad of ["192.0.2", "192.0.2.256", "192.0.2.1.1", "2001:db8::1", "example.org", ""]) {
      expect(isIPv4(bad)).toBe(false);
    }
  });

  it("recognises IPv6 addresses", () => {
    for (const good of ["2001:db8::10", "::1", "2001:DB8:0:0:0:0:0:1", "::ffff:192.0.2.1"]) {
      expect(isIPv6(good)).toBe(true);
    }
    for (const bad of ["192.0.2.10", "2001:db8::10::1", "2001:db8:::1", "2001:db8::g", "example.org", "", "2001:db8::1/64"]) {
      expect(isIPv6(bad)).toBe(false);
    }
  });
});
