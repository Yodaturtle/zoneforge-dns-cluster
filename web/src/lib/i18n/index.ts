// Texts of the interface. Every visible text comes from the language packs
// shared with the server (locales/ at the repository root).
//
// Keys are dotted paths. Placeholders are named and written as {name}. A
// plural text is an object with the forms "one" and "other", chosen by the
// parameter "count".
//
// English is the source language and always loaded; a text missing in
// another pack falls back to it. Other packs are loaded when they are used.

import source from "$locales/en.json";

export type Params = Record<string, string | number>;
export type Language = "en" | "de";

/** The language packs, the source language first. */
export const LANGUAGES: Language[] = ["en", "de"];
export const SOURCE_LANGUAGE: Language = "en";

type Entry = string | { one?: string; other: string };
type Catalog = Map<string, Entry>;

const loaders: Record<Exclude<Language, "en">, () => Promise<{ default: unknown }>> = {
  de: () => import("$locales/de.json"),
};

function isPlural(node: Record<string, unknown>): boolean {
  return typeof node.other === "string" && Object.keys(node).every((k) => k === "one" || k === "other");
}

function flatten(prefix: string, node: Record<string, unknown>, out: Catalog): Catalog {
  for (const [name, value] of Object.entries(node)) {
    const key = prefix ? `${prefix}.${name}` : name;
    if (typeof value === "string") out.set(key, value);
    else if (value && typeof value === "object") {
      const child = value as Record<string, unknown>;
      if (isPlural(child)) out.set(key, child as Entry);
      else flatten(key, child, out);
    }
  }
  return out;
}

const catalogs = new Map<Language, Catalog>([
  [SOURCE_LANGUAGE, flatten("", source as Record<string, unknown>, new Map())],
]);
const warned = new Set<string>();

let active: Language = SOURCE_LANGUAGE;
let flat: Catalog = catalogs.get(SOURCE_LANGUAGE)!;
let plural = new Intl.PluralRules(active);

export function isLanguage(value: unknown): value is Language {
  return typeof value === "string" && (LANGUAGES as string[]).includes(value);
}

/** The language texts are currently shown in. */
export function language(): Language {
  return active;
}

/**
 * Loads the pack of a language and makes it the one t() answers from. Texts
 * already on the page keep their language; callers reload the page where
 * that matters.
 */
export async function useLanguage(next: Language): Promise<void> {
  let catalog = catalogs.get(next);
  if (!catalog) {
    const module = await loaders[next as Exclude<Language, "en">]();
    catalog = flatten("", module.default as Record<string, unknown>, new Map());
    catalogs.set(next, catalog);
  }
  active = next;
  flat = catalog;
  plural = new Intl.PluralRules(next);
  if (typeof document !== "undefined") document.documentElement.lang = next;
}

function fill(text: string, params?: Params): string {
  if (!params) return text;
  return text.replace(/\{(\w+)\}/g, (match, name: string) =>
    name in params ? String(params[name]) : match);
}

/** Returns the text for key with its placeholders filled in. */
export function t(key: string, params?: Params): string {
  const entry = flat.get(key) ?? catalogs.get(SOURCE_LANGUAGE)!.get(key);
  if (entry === undefined) {
    if (!warned.has(key)) {
      warned.add(key);
      console.warn(`Text missing in language pack: ${key}`);
    }
    return `⟦${key}⟧`;
  }
  if (typeof entry === "string") return fill(entry, params);
  const count = Number(params?.count ?? 0);
  const form = plural.select(count) === "one" && entry.one !== undefined ? entry.one : entry.other;
  return fill(form, params);
}

/** All keys of the source language pack, for the completeness test. */
export function keys(): string[] {
  return [...catalogs.get(SOURCE_LANGUAGE)!.keys()];
}

const LOCALES: Record<Language, string> = { en: "en-GB", de: "de-DE" };

/** The locale dates, numbers and sorting follow in the current language. */
export function locale(): string {
  return LOCALES[active];
}
