// Stored values in the record dialog: names for addresses and the counterpart
// of a system in the other IP version.

import type { RecordValueTemplate } from "$lib/api/types";

/**
 * Two values count as equal when they match character by character. Only
 * surrounding whitespace and letter case do not count: 2001:DB8:… and 2001:db8:… are
 * the same address, and DNS names are case-insensitive.
 */
export function sameValue(a: string, b: string): boolean {
  return a.trim().toLowerCase() === b.trim().toLowerCase();
}

/** The names of the stored values an input matches exactly. */
export function matchingNames(templates: RecordValueTemplate[], value: string): string[] {
  if (value.trim() === "") return [];
  const names: string[] = [];
  for (const entry of templates) {
    if (sameValue(entry.value, value) && !names.includes(entry.name)) names.push(entry.name);
  }
  return names;
}

/**
 * The core of a name without hints at the IP version or record type.
 * "Webserver", "Webserver IPv4", "Webserver (v6)" and "Webserver AAAA" mean
 * the same system.
 */
export function systemName(name: string): string {
  return name
    .toLowerCase()
    .replace(/[()\[\]_\-–/,:]+/g, " ")
    .split(/\s+/)
    .filter((part) => part !== "" && !/^(ipv?4|ipv?6|v4|v6|a|aaaa)$/.test(part))
    .join(" ");
}

/**
 * The addresses of the other IP version for the values entered.
 *
 * For every value matching exactly one stored value, a stored value of the
 * other type with the same name is looked up - first literally, then by the
 * core of the name. Without a match the list stays empty; nothing is guessed.
 */
export function companionValues(
  values: string[], own: RecordValueTemplate[], other: RecordValueTemplate[],
): string[] {
  const result: string[] = [];
  for (const value of values) {
    for (const name of matchingNames(own, value)) {
      const exact = other.find((entry) => entry.name.trim().toLowerCase() === name.trim().toLowerCase());
      const core = systemName(name);
      const match = exact ?? (core === "" ? undefined : other.find((entry) => systemName(entry.name) === core));
      if (match) {
        if (!result.some((existing) => sameValue(existing, match.value))) result.push(match.value);
        break;
      }
    }
  }
  return result;
}

export function isIPv4(value: string): boolean {
  const parts = value.trim().split(".");
  return parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

export function isIPv6(value: string): boolean {
  const text = value.trim();
  if (!/^[0-9a-fA-F:.]+$/.test(text) || !text.includes(":")) return false;
  try {
    // The URL parser checks the notation of an IPv6 address completely.
    return new URL(`http://[${text}]/`).hostname !== "";
  } catch {
    return false;
  }
}
