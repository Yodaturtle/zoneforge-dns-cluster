import { t } from "$lib/i18n";

/** Joins the first three failure labels and counts the remaining ones. */
export function failedSummary(failed: string[]): string {
  const shown = failed.slice(0, 3).join(" · ");
  if (failed.length <= 3) return shown;
  return `${shown} · ${t("common.more_count", { count: failed.length - 3 })}`;
}
