import { describe, expect, it } from "vitest";
import {
  emptyRow, exactEntry, linksFromRows, pickerSections, rowsFromLinks, unresolvedRows,
  type DirectoryEntry,
} from "$features/users/external-links";

const entries: DirectoryEntry[] = [
  { kind: "group", value: "/Apps/Zoneforge/SystemAdministrators", id: "g1", source: "directory" },
  { kind: "group", value: "/Apps/Zoneforge/ZoneEditors", id: "g2", source: "directory" },
  { kind: "role", value: "Managers", id: "r1", source: "directory" },
  { kind: "role", value: "SystemAdministrator", id: "r2", source: "directory" },
  { kind: "client_role", value: "SystemAdministrator", id: "c1", source: "directory" },
  { kind: "client_role", value: "ZoneEditors", id: "", source: "seen" },
];

describe("selection list for groups and roles", () => {
  it("shows everything without input, separated by kind and in fixed order", () => {
    const sections = pickerSections(entries, "", new Set());
    expect(sections.map((section) => section.kind)).toEqual(["group", "role", "client_role"]);
    expect(sections.map((section) => section.options.length)).toEqual([2, 2, 2]);
    expect(sections.flatMap((section) => section.options).every((option) => !option.custom)).toBe(true);
  });

  it("finds entries by part of the name, ignoring letter case", () => {
    const sections = pickerSections(entries, "zoneeditors", new Set());
    expect(sections.flatMap((section) => section.options.filter((option) => !option.custom).map((option) => option.value)))
      .toEqual(["/Apps/Zoneforge/ZoneEditors", "ZoneEditors"]);
  });

  it("does not offer what another row already uses", () => {
    const taken = new Set(["group\u0000/apps/zoneforge/systemadministrators", "role\u0000Managers"]);
    const values = pickerSections(entries, "", taken).flatMap((section) => section.options.map((option) => option.value));
    expect(values).not.toContain("/Apps/Zoneforge/SystemAdministrators");
    expect(values).not.toContain("Managers");
    // The role with the same name of another kind is a different entry.
    expect(values.filter((value) => value === "SystemAdministrator")).toHaveLength(2);
  });

  it("offers input found in no list as a free value - a path only as a group", () => {
    const path = pickerSections(entries, "/Apps/Zoneforge/New", new Set());
    expect(path.flatMap((section) => section.options.filter((option) => option.custom)))
      .toEqual([{ kind: "group", value: "/Apps/Zoneforge/New", id: "", custom: true }]);

    const name = pickerSections(entries, "Accounting", new Set());
    expect(name.flatMap((section) => section.options.filter((option) => option.custom).map((option) => option.kind)))
      .toEqual(["role", "client_role"]);
  });

  it("offers no free value when the entry already exists in this kind", () => {
    const sections = pickerSections(entries, "Managers", new Set());
    const custom = sections.flatMap((section) => section.options.filter((option) => option.custom));
    // "Board" exists as a role, not as a client role.
    expect(custom.map((option) => option.kind)).toEqual(["client_role"]);
  });
});

describe("input without selection", () => {
  it("counts as chosen when it matches exactly one entry", () => {
    expect(exactEntry(entries, " managers", new Set())).toBeNull();
    expect(exactEntry(entries, "Managers ", new Set())?.id).toBe("r1");
    expect(exactEntry(entries, "/apps/zoneforge/zoneeditors", new Set())?.id).toBe("g2");
  });

  it("stays open when it matches a role and a client role at once", () => {
    expect(exactEntry(entries, "SystemAdministrator", new Set())).toBeNull();
    // If one of the two is already used, the input is unambiguous.
    expect(exactEntry(entries, "SystemAdministrator", new Set(["role\u0000SystemAdministrator"]))?.id).toBe("c1");
  });
});

describe("rows and assignments", () => {
  it("transfers only chosen rows, without duplicates and without subgroups on roles", () => {
    const rows = [
      ...rowsFromLinks([
        { kind: "group", value: "/Apps/Zoneforge/ZoneEditors", include_children: true, external_id: "g2", missing: false },
        { kind: "role", value: "Managers", include_children: false, external_id: "r1", missing: true },
      ]),
      { ...emptyRow(), kind: "group" as const, text: "/apps/zoneforge/zoneeditors" },
      { ...emptyRow(), kind: "client_role" as const, text: " SystemAdministrator ", include_children: true },
      { ...emptyRow(), text: "typed, not chosen" },
      emptyRow(),
    ];

    expect(linksFromRows(rows)).toEqual([
      { kind: "group", value: "/Apps/Zoneforge/ZoneEditors", include_children: true, external_id: "g2" },
      { kind: "role", value: "Managers", include_children: false, external_id: "r1" },
      { kind: "client_role", value: "SystemAdministrator", include_children: false, external_id: "" },
    ]);
    expect(unresolvedRows(rows).map((row) => row.text)).toEqual(["typed, not chosen"]);
  });
});
