// Time values.
//
// A status without a time claims a freshness it does not have. A relative
// time therefore almost always accompanies states, with the exact value as
// tooltip.

import { t, locale } from "$lib/i18n";
export function parseTimestamp(value: string | undefined | null): Date | null {
  if (!value) return null;

  const parsed = Date.parse(value.replace(" ", "T"));
  return Number.isNaN(parsed) ? null : new Date(parsed);
}

export function relativeTime(value: string | undefined | null): string {
  const then = parseTimestamp(value);
  if (!then) return t("common.state.never");

  const seconds = Math.max(0, Math.round((Date.now() - then.getTime()) / 1000));

  if (seconds < 45) return t("time.just_now");
  if (seconds < 3600) return t("time.minutes_ago", { count: Math.max(1, Math.round(seconds / 60)) });
  if (seconds < 86400) return t("time.hours_ago", { count: Math.max(1, Math.round(seconds / 3600)) });
  if (seconds < 172800) return t("time.yesterday");
  return t("time.days_ago", { count: Math.round(seconds / 86400) });
}

export function exactTime(value: string | undefined | null): string {
  const then = parseTimestamp(value);
  if (!then) return "";

  return then.toLocaleString(locale(), {
    year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}

/** clockTime shortens a timestamp to the time of day, for log lines. */
export function clockTime(value: string | undefined | null): string {
  const then = parseTimestamp(value);
  if (!then) return "";

  return then.toLocaleTimeString(locale(), {
    hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}

export function duration(milliseconds: number): string {
  if (milliseconds < 1000) return `${Math.round(milliseconds)} ms`;
  if (milliseconds < 60000) return `${(milliseconds / 1000).toFixed(1)} s`;
  return `${Math.round(milliseconds / 60000)} min`;
}

/** Human-readable duration for incidents that may last hours or days. */
export function longDuration(seconds: number | undefined | null): string {
  const total = Math.max(0, Math.round(seconds ?? 0));
  if (total < 60) return `${total} s`;

  const minutes = Math.floor(total / 60);
  if (minutes < 60) return `${minutes} min`;

  const hours = Math.floor(minutes / 60);
  const remainingMinutes = minutes % 60;
  if (hours < 24) return remainingMinutes > 0 ? `${hours} h ${remainingMinutes} min` : `${hours} h`;

  const days = Math.floor(hours / 24);
  const remainingHours = hours % 24;
  return remainingHours > 0 ? t("common.unit.days_hours", { days, hours: remainingHours }) : t("common.unit.days_short", { days });
}

/** Formats a calendar day given as YYYY-MM-DD, without shifting time zones. */
export function formatDay(value: string): string {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  if (!match) return value;
  return new Date(Number(match[1]), Number(match[2]) - 1, Number(match[3])).toLocaleDateString(locale());
}

/**
 * axisLabel names the points of a time axis: the time of day over a few
 * hours, date and time over up to two days, the date over longer spans.
 */
export function axisLabel(value: string | undefined | null, first: string | undefined | null, last: string | undefined | null): string {
  const at = parseTimestamp(value);
  const from = parseTimestamp(first);
  const to = parseTimestamp(last);
  if (!at) return "";

  const hours = from && to ? (to.getTime() - from.getTime()) / 3_600_000 : 0;
  if (hours <= 6) {
    return at.toLocaleTimeString(locale(), { hour: "2-digit", minute: "2-digit" });
  }
  if (hours <= 48) {
    return at.toLocaleString(locale(), { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
  }
  return at.toLocaleDateString(locale(), { day: "2-digit", month: "2-digit" });
}
