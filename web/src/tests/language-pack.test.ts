import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { keys, language, locale, t, useLanguage } from "$lib/i18n";

// The language packs are shared by the web interface and the server. These
// tests read the sources of both and compare the keys they use with the keys
// the source language pack contains.

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const KEY = /^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$/;

function files(dir: string, pattern: RegExp, skip: RegExp): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (skip.test(full)) continue;
    if (entry.isDirectory()) out.push(...files(full, pattern, skip));
    else if (pattern.test(entry.name)) out.push(full);
  }
  return out;
}

const webSources = files(path.join(repo, "web/src"), /\.(ts|svelte)$/, /[\\/]tests[\\/]|\.d\.ts$/);
const goSources = files(repo, /\.go$/, /[\\/](web|node_modules|tests|\.git)[\\/]|_test\.go$/);

/** Keys passed to t() or to the text functions of the server, including both arms of a conditional. */
function usedKeys(source: string, call: RegExp): string[] {
  const found: string[] = [];
  for (const match of source.matchAll(call)) {
    const args = match[1];
    for (const literal of args.matchAll(/"([^"\\]+)"/g)) {
      if (KEY.test(literal[1])) found.push(literal[1]);
    }
  }
  return found;
}

/** Every string literal that looks like a key, wherever it appears. */
function keyLiterals(source: string): Set<string> {
  const found = new Set<string>();
  for (const literal of source.matchAll(/["`]([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+)["`]/g)) found.add(literal[1]);
  return found;
}

/**
 * Beginnings of keys that are completed at run time, such as "privacy.flag."
 * followed by the name of a mark. Every key below such a beginning counts as
 * referenced.
 */
function keyPrefixes(source: string): Set<string> {
  const found = new Set<string>();
  for (const literal of source.matchAll(/["`]([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)*\.)(?:["`]|\$\{)/g)) found.add(literal[1]);
  return found;
}

const webCall = /\bt\(\s*((?:[^()"]|"[^"]*")*?)[,)]/g;
// T(key), TC(ctx, key) and TL(lang, key): the first argument of the last two
// is skipped, whether it is a name or a call such as r.Context().
const goCall = /\bi18n\.(?:T\(|T[CL]\(\s*[\w.]+(?:\([^()]*\))?\s*,)\s*((?:[^()"]|"[^"]*")*?)[,)]/g;

describe("language pack", () => {
  const available = new Set(keys());

  it("contains every key the interface uses", () => {
    const missing: string[] = [];
    for (const file of webSources) {
      for (const key of usedKeys(fs.readFileSync(file, "utf8"), webCall)) {
        if (!available.has(key)) missing.push(`${path.relative(repo, file)}: ${key}`);
      }
    }
    expect(missing).toEqual([]);
  });

  it("contains every key the server uses", () => {
    const missing: string[] = [];
    for (const file of goSources) {
      for (const key of usedKeys(fs.readFileSync(file, "utf8"), goCall)) {
        if (!available.has(key)) missing.push(`${path.relative(repo, file)}: ${key}`);
      }
    }
    expect(missing).toEqual([]);
  });

  it("contains no key that is used nowhere", () => {
    const referenced = new Set<string>();
    const prefixes = new Set<string>();
    for (const file of [...webSources, ...goSources]) {
      const source = fs.readFileSync(file, "utf8");
      for (const key of keyLiterals(source)) referenced.add(key);
      for (const prefix of keyPrefixes(source)) prefixes.add(prefix);
    }
    const completed = (key: string) => [...prefixes].some((prefix) => key.startsWith(prefix));
    const orphaned = [...available].filter((key) => !referenced.has(key) && !completed(key)).sort();
    expect(orphaned).toEqual([]);
  });

  it("fills placeholders and chooses the plural form", () => {
    expect(t("common.count_of", { shown: 3, total: 7 })).toBe("3 of 7");
    expect(t("users.passkey.count", { count: 1 })).toBe("1 passkey");
    expect(t("users.passkey.count", { count: 2 })).toBe("2 passkeys");
  });

  it("shows a missing key visibly", () => {
    expect(t("does.not.exist")).toBe("⟦does.not.exist⟧");
  });

  it("has only named placeholders in every text", () => {
    for (const pack of ["en", "de"]) {
      const catalog = fs.readFileSync(path.join(repo, `locales/${pack}.json`), "utf8");
      expect(catalog).not.toMatch(/\{\d+\}/);
    }
  });

  it("switches language, locale and plural rules together", async () => {
    await useLanguage("de");
    expect(language()).toBe("de");
    expect(locale()).toBe("de-DE");
    expect(t("common.count_of", { shown: 3, total: 7 })).toBe("3 von 7");
    
    await useLanguage("en");
    expect(t("common.count_of", { shown: 3, total: 7 })).toBe("3 of 7");
    expect(locale()).toBe("en-GB");
  });
});
