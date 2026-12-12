// Translation of technical states into what the interface shows.
//
// In one place, so the same state does not get three different words in
// three places.

import type { DNSSECState, ObservedState, Zone } from "$lib/api/types";
import { t } from "$lib/i18n";

export type Tone = "ok" | "warn" | "critical" | "neutral";

export interface StatusView {
  label: string;
  tone: Tone;
  detail?: string;
}

export function nodeStatus(status: string): StatusView {
  switch (status) {
    case "healthy":
      return { label: t("status.node.healthy"), tone: "ok" };
    case "degraded":
      return { label: t("common.state.impaired"), tone: "warn" };
    case "unreachable":
      return { label: t("common.state.unreachable"), tone: "critical" };
    case "unknown":
    case "":
      return { label: t("status.node.unchecked"), tone: "neutral" };
    default:
      return { label: status, tone: "neutral" };
  }
}

export function observedState(state: ObservedState): StatusView {
  switch (state) {
    case "present":
      return { label: t("status.observed.present"), tone: "ok" };
    case "missing":
      return { label: t("status.observed.missing"), tone: "critical" };
    case "unreachable":
      return { label: t("nodes.state.unreachable"), tone: "warn" };
    default:
      return { label: t("status.node.unchecked"), tone: "neutral" };
  }
}

export function dnssecStatus(state: DNSSECState): StatusView {
  switch (state) {
    case "unsigned":
      return { label: t("common.state.inactive"), tone: "neutral" };

    case "signed_local_only":
      return {
        label: t("status.dnssec.signed_local_only"),
        tone: "warn",
        detail: t("status.dnssec.signed_local_only_detail"),
      };

    case "waiting_for_parent_ds":
      return {
        label: t("status.dnssec.waiting_for_parent_ds"),
        tone: "warn",
        detail: t("status.dnssec.waiting_for_parent_ds_detail"),
      };

    case "secure":
      return { label: t("common.state.active"), tone: "ok" };

    case "ds_mismatch":
      return {
        label: t("status.dnssec.ds_mismatch"),
        tone: "critical",
        detail: t("status.dnssec.ds_mismatch_detail"),
      };

    case "broken":
      return {
        label: t("status.dnssec.broken"),
        tone: "critical",
        detail: t("status.dnssec.broken_detail"),
      };

    default:
      return { label: state, tone: "neutral" };
  }
}

/** syncStatus summarises whether a zone is where it should be. */
export function syncStatus(zone: Zone): StatusView {
  if (zone.remote && (zone.remote_available === false || zone.remote_stale)) {
    return {
      label: t("common.state.unknown_status"),
      tone: "warn",
      detail: t("status.sync.remote_unreachable"),
    };
  }

  if (zone.missing_since) {
    return {
      label: t("status.observed.missing"),
      tone: "critical",
      detail: t("status.sync.missing_on_primary"),
    };
  }

  if (zone.infrastructure_hidden) {
    return zone.in_sync
      ? { label: t("common.state.in_sync"), tone: "ok" }
      : { label: t("status.sync.deviation"), tone: "warn", detail: t("status.sync.deviation_detail") };
  }

  if (!zone.placements || zone.placements.length === 0) {
    return { label: t("status.sync.no_nodes"), tone: "warn" };
  }

  const broken = zone.placements.filter((p) => p.observed_state !== "present");
  if (broken.length > 0) {
    return {
      label: t("status.sync.deviation"),
      tone: "warn",
      detail: t("status.sync.nodes_affected", {
        nodes: broken
          .map((p) => t("status.sync.node_state", { node: p.node_name, state: observedState(p.observed_state).label }))
          .join(", "),
      }),
    };
  }

  // A secondary that never queried the primary successfully is not a running
  // operation but an error. PowerDNS reports that as last_check = 0.
  const neverChecked = zone.placements.filter(
    (p) => p.role === "secondary" && !p.observed_last_check);

  // A newly created zone has no last_check yet, because PowerDNS runs the
  // transfer in the background. Reporting it in red would be wrong: it is the
  // normal case of the first minute.
  const justCreated = minutesSince(Date.parse(zone.created_at) / 1000) < 5;

  if (neverChecked.length > 0 && justCreated) {
    return {
      label: t("status.sync.transfer_running"),
      tone: "warn",
      detail: t("status.sync.just_created"),
    };
  }

  if (neverChecked.length > 0) {
    return {
      label: t("status.sync.no_transfer"),
      tone: "critical",
      detail: t("status.sync.never_reached_primary", {
        count: neverChecked.length,
        nodes: neverChecked.map((p) => p.node_name).join(", "),
      }),
    };
  }

  const serials = new Set(zone.placements.map((p) => p.observed_serial));
  if (serials.size > 1) {
    // Shortly after a change a difference is normal - the transfer takes
    // time. After hours it is not, and "transfer running" would then be
    // glossing over it.
    // Only secondaries have a last_check - a primary asks nobody. Counting it
    // gave "since unknown time", because its value is 0.
    const checks = zone.placements
      .filter((p) => p.role === "secondary" && p.observed_last_check > 0)
      .map((p) => minutesSince(p.observed_last_check));

    const stale = checks.some((minutes) => minutes > 15);

    // Which node reports what. Without it the message cannot be verified: one
    // sees that something is wrong, but not where.
    const byNode = zone.placements
      .map((p) => `${p.node_name}: ${p.observed_serial || "—"}`)
      .join(", ");

    if (stale) {
      const oldest = Math.max(...checks);

      return {
        label: t("status.sync.out_of_sync"),
        tone: "critical",
        detail: t("status.sync.out_of_sync_detail", { serials: byNode, since: describeMinutes(oldest) }),
      };
    }

    return {
      label: t("status.sync.transfer_running"),
      tone: "warn",
      detail: t("status.sync.recent_change", { serials: byNode }),
    };
  }

  return { label: t("common.state.in_sync"), tone: "ok" };
}

/** minutesSince converts a Unix time to minutes. 0 counts as very old. */
function minutesSince(unixSeconds: number): number {
  if (!unixSeconds) return Number.MAX_SAFE_INTEGER;
  return (Date.now() / 1000 - unixSeconds) / 60;
}

function describeMinutes(minutes: number): string {
  if (!Number.isFinite(minutes) || minutes > 1e6) return t("status.duration.unknown");
  if (minutes < 90) return t("status.duration.minutes", { count: Math.round(minutes) });
  if (minutes < 2880) return t("status.duration.hours", { count: Math.round(minutes / 60) });
  return t("status.duration.days", { count: Math.round(minutes / 1440) });
}

export function operationStatus(status: string): StatusView {
  switch (status) {
    case "succeeded":
      return { label: t("common.state.successful"), tone: "ok" };
    case "partial":
      return { label: t("status.operation.partial"), tone: "warn" };
    case "failed":
      return { label: t("common.state.failed"), tone: "critical" };
    case "running":
      return { label: t("status.operation.running"), tone: "neutral" };
    default:
      return { label: status, tone: "neutral" };
  }
}

export type ConnectionStatus = "not_configured" | "saved_inactive" | "active" | "active_check_failed";

/** The common state of a connection to another system (14.6). */
export function connectionStatusLabel(status: ConnectionStatus): string {
  switch (status) {
    case "active": return t("connection.status.active");
    case "active_check_failed": return t("connection.status.active_check_failed");
    case "saved_inactive": return t("connection.status.saved_inactive");
    default: return t("connection.status.not_configured");
  }
}

export function connectionStatusTone(status: ConnectionStatus): "ok" | "warn" | "critical" | "neutral" {
  switch (status) {
    case "active": return "ok";
    case "active_check_failed": return "critical";
    case "saved_inactive": return "warn";
    default: return "neutral";
  }
}

/** State of a node, with "switched off" taking precedence over the last check. */
export function nodeState(node: { status: string; active?: boolean }): StatusView {
  if (node.active === false) return { label: t("connection.status.saved_inactive"), tone: "neutral" };
  return nodeStatus(node.status);
}
