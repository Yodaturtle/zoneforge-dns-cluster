import { t } from "$lib/i18n";
import type { RRset } from "$lib/api/types";

export interface SOASettings {
  ttl: number;
  refresh: number;
  retry: number;
  expire: number;
  negative_ttl: number;
}

export interface SOAInfo extends SOASettings {
  primary: string;
  rname: string;
  mailbox: string;
  serial: string;
}

export const RECOMMENDED_SOA: SOASettings = {
  ttl: 3600,
  refresh: 3600,
  retry: 900,
  expire: 1209600,
  negative_ttl: 600,
};

function withoutDot(value: string): string {
  return value.endsWith(".") ? value.slice(0, -1) : value;
}

function mailbox(value: string): string {
  const raw = withoutDot(value);
  if (raw.includes("\\")) return raw;
  const dot = raw.indexOf(".");
  if (dot <= 0 || dot === raw.length - 1) return raw;
  return `${raw.slice(0, dot)}@${raw.slice(dot + 1)}`;
}

export function parseSOA(records: RRset[]): SOAInfo | null {
  const rrset = records.find((entry) => entry.type.toUpperCase() === "SOA");
  const value = rrset?.contents?.[0]?.trim();
  if (!rrset || !value) return null;
  const fields = value.split(/\s+/);
  if (fields.length !== 7) return null;
  const [primary, rname, serial, refresh, retry, expire, negativeTTL] = fields;
  const numbers = [refresh, retry, expire, negativeTTL].map((entry) => Number(entry));
  if (numbers.some((entry) => !Number.isFinite(entry) || entry <= 0)) return null;
  return {
    primary: withoutDot(primary),
    rname,
    mailbox: mailbox(rname),
    serial,
    refresh: numbers[0],
    retry: numbers[1],
    expire: numbers[2],
    negative_ttl: numbers[3],
    ttl: rrset.ttl,
  };
}

export function duration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return "—";
  if (seconds % 86400 === 0) {
    const days = seconds / 86400;
    return `${days} ${days === 1 ? t("common.unit.day") : t("common.unit.days")}`;
  }
  if (seconds % 3600 === 0) {
    const hours = seconds / 3600;
    return `${hours} ${hours === 1 ? t("common.unit.hour") : t("common.unit.hours")}`;
  }
  if (seconds % 60 === 0) return t("common.unit.minutes_short", { minutes: seconds / 60 });
  return t("common.unit.seconds_abbr", { seconds });
}

export function isDEZone(zoneName: string): boolean {
  const normalized = zoneName.trim().toLowerCase().replace(/\.$/, "");
  return normalized === "de" || normalized.endsWith(".de");
}

export function denicSOAWarnings(zoneName: string, settings: SOASettings): string[] {
  if (!isDEZone(zoneName)) return [];

  const warnings: string[] = [];
  if (settings.refresh < 3600 || settings.refresh > 86400) {
    warnings.push(t("soa.denic.refresh"));
  }
  if (settings.retry < 900 || settings.retry > 28800) {
    warnings.push(t("soa.denic.retry"));
  }
  if (settings.refresh > 0) {
    const minimum = settings.refresh / 8;
    const maximum = settings.refresh / 3;
    if (settings.retry < minimum || settings.retry > maximum) {
      warnings.push(t("soa.denic.retry_ratio"));
    }
  }
  if (settings.expire < 604800 || settings.expire > 3600000) {
    warnings.push(t("soa.denic.expire"));
  }
  if (settings.negative_ttl < 180 || settings.negative_ttl > 86400) {
    warnings.push(t("soa.denic.negative_ttl"));
  }
  return warnings;
}
