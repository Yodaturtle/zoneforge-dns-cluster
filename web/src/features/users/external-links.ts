// Assignment of a group to groups and roles of the identity provider.

import { t } from "$lib/i18n";
export type LinkKind = "group" | "role" | "client_role";

export interface ExternalLink {
  id?: string;
  kind: LinkKind;
  value: string;
  include_children: boolean;
  /** Identifier at the identity provider; empty if the value does not come from its directory. */
  external_id: string;
  /** The identity provider no longer knows the identifier. */
  missing: boolean;
}

export interface DirectoryEntry {
  kind: LinkKind;
  value: string;
  id: string;
  source: "directory" | "seen";
}

export interface DirectoryKindStatus {
  read: boolean;
  count: number;
  error?: string;
}

export interface DirectoryStatus {
  enabled: boolean;
  supported: boolean;
  fetched_at?: string;
  error?: string;
  groups: DirectoryKindStatus;
  roles: DirectoryKindStatus;
  client_roles: DirectoryKindStatus;
}

export interface Directory {
  entries: DirectoryEntry[];
  status: DirectoryStatus;
}

/** A row in the editor. As long as kind is empty, nothing was chosen. */
export interface LinkRow {
  key: number;
  kind: LinkKind | "";
  text: string;
  include_children: boolean;
  external_id: string;
  missing: boolean;
}

export const LINK_KINDS: LinkKind[] = ["group", "role", "client_role"];

export function kindLabel(kind: LinkKind | ""): string {
  switch (kind) {
    case "group": return t("users.field.group");
    case "role": return t("users.field.role");
    case "client_role": return t("sso.kind.client_role");
    default: return "";
  }
}

export function kindHeading(kind: LinkKind): string {
  switch (kind) {
    case "group": return t("users.field.groups");
    case "role": return t("users.field.roles");
    case "client_role": return t("users.field.client_roles");
  }
}

/**
 * Comparison key as on the server: group paths case-insensitive, role names
 * exact.
 */
export function linkKey(kind: string, value: string): string {
  const trimmed = value.trim();
  return kind === "group" ? `group\u0000${trimmed.toLowerCase()}` : `${kind}\u0000${trimmed}`;
}

let nextKey = 1;

export function emptyRow(): LinkRow {
  return { key: nextKey++, kind: "", text: "", include_children: false, external_id: "", missing: false };
}

export function rowsFromLinks(links: ExternalLink[] | undefined): LinkRow[] {
  return (links ?? []).map((link) => ({
    key: nextKey++,
    kind: link.kind,
    text: link.value,
    include_children: link.kind === "group" && link.include_children,
    external_id: link.external_id ?? "",
    missing: link.missing ?? false,
  }));
}

/** Rows containing something without a choice. */
export function unresolvedRows(rows: LinkRow[]): LinkRow[] {
  return rows.filter((row) => row.kind === "" && row.text.trim() !== "");
}

export function linksFromRows(rows: LinkRow[]): Omit<ExternalLink, "id" | "missing">[] {
  const seen = new Set<string>();
  const result: Omit<ExternalLink, "id" | "missing">[] = [];
  for (const row of rows) {
    if (row.kind === "" || row.text.trim() === "") continue;
    const key = linkKey(row.kind, row.text);
    if (seen.has(key)) continue;
    seen.add(key);
    result.push({
      kind: row.kind,
      value: row.text.trim(),
      include_children: row.kind === "group" && row.include_children,
      external_id: row.external_id,
    });
  }
  return result;
}

export interface PickerOption {
  kind: LinkKind;
  value: string;
  id: string;
  /** Free input that is not in the directory. */
  custom: boolean;
}

export interface PickerSection {
  kind: LinkKind;
  options: PickerOption[];
  /** There are more matches than shown. */
  more: boolean;
}

export const PICKER_LIMIT = 100;

/**
 * What the selection field offers for an input: per kind the matches from
 * the directory, without what other rows already use. If the input is in no
 * list, it is offered at the end as a free value - a path only as a group,
 * everything else as a role.
 */
export function pickerSections(
  entries: DirectoryEntry[], needle: string, taken: Set<string>,
): PickerSection[] {
  const wanted = needle.trim().toLowerCase();
  const sections: PickerSection[] = [];

  for (const kind of LINK_KINDS) {
    const matches = entries.filter((entry) =>
      entry.kind === kind
      && !taken.has(linkKey(entry.kind, entry.value))
      && (wanted === "" || entry.value.toLowerCase().includes(wanted)));
    const options: PickerOption[] = matches.slice(0, PICKER_LIMIT).map((entry) => ({
      kind: entry.kind, value: entry.value, id: entry.id, custom: false,
    }));

    const typed = needle.trim();
    const isPath = typed.startsWith("/");
    const fits = kind === "group" ? isPath : !isPath;
    const listed = entries.some((entry) => entry.kind === kind && linkKey(kind, entry.value) === linkKey(kind, typed));
    if (typed !== "" && typed !== "/" && fits && !listed && !taken.has(linkKey(kind, typed))) {
      options.push({ kind, value: typed, id: "", custom: true });
    }

    if (options.length > 0) {
      sections.push({ kind, options, more: matches.length > PICKER_LIMIT });
    }
  }
  return sections;
}

/** The one entry an input matches exactly - or none. */
export function exactEntry(entries: DirectoryEntry[], text: string, taken: Set<string>): DirectoryEntry | null {
  const typed = text.trim();
  if (typed === "") return null;
  const matches = entries.filter((entry) =>
    linkKey(entry.kind, entry.value) === linkKey(entry.kind, typed)
    && !taken.has(linkKey(entry.kind, entry.value)));
  return matches.length === 1 ? matches[0] : null;
}
