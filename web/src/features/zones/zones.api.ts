// API calls around zones.
//
// One file per feature: pages should not need to know URLs, and a changed
// endpoint has exactly one place to change.

import { t } from "$lib/i18n";
import { api, withStepUp } from "$lib/api/client";
import type { Cluster, Node, Operation, RecordTypeInfo, RegistrationData, RRset, Zone } from "$lib/api/types";
import type { SOASettings } from "./soa";

export interface ZoneListResult {
  zones: Zone[];
}

export interface DiscoveredZone {
  name: string;
  node_ids: string[];
  node_names: string[];
  roles: string[];
}

export async function listZones(options: { refreshRemote?: boolean } = {}): Promise<Zone[]> {
  const suffix = options.refreshRemote ? "?refresh_remote=1" : "";
  const result = await api.get<ZoneListResult>(`/api/v1/zones${suffix}`);
  return result.zones ?? [];
}

export async function getZone(id: string): Promise<Zone> {
  const result = await api.get<{ zone: Zone }>(`/api/v1/zones/${id}`);
  return result.zone;
}

export async function refreshZone(id: string): Promise<Zone> {
  const result = await api.post<{ zone: Zone }>(`/api/v1/zones/${id}/refresh`);
  return result.zone;
}

export interface SyncResult {
  checked: number;
  missing: Zone[];
  discovered: DiscoveredZone[];
  problems: string[];
}

export function syncZones(): Promise<SyncResult> {
  return api.post<SyncResult>("/api/v1/zones/sync");
}

export interface CreateZoneInput {
  name: string;
  cluster_id: string;
  primary_node_id?: string;
  nameservers?: string[];
}

export function createZone(input: CreateZoneInput): Promise<{ zone: Zone; operation?: { message: string } }> {
  return api.post<{ zone: Zone; operation?: { message: string } }>("/api/v1/zones", input);
}

export async function listZonePlacementTargets(): Promise<{ clusters: Cluster[]; nodes: Node[] }> {
  const result = await api.get<{ clusters: Cluster[]; nodes: Node[] }>("/api/v1/zones/placement-targets");
  return { clusters: result.clusters ?? [], nodes: result.nodes ?? [] };
}

export function deleteZone(id: string, onNodes: boolean): Promise<{ operation?: Operation; note?: string }> {
  // Protected: requires a fresh confirmation.
  return withStepUp(() =>
    api.delete(`/api/v1/zones/${id}${onNodes ? "?delete_data=true" : ""}`));
}

export function restoreZone(id: string): Promise<{ operation: Operation }> {
  return api.post<{ operation: Operation }>(`/api/v1/zones/${id}/restore`);
}

export function confirmDeletion(id: string): Promise<{ operation: Operation }> {
  return api.post<{ operation: Operation }>(`/api/v1/zones/${id}/confirm-deletion`);
}

export interface Finding {
  severity: "critical" | "warning" | "info";
  kind: string;
  message: string;
  /** Whether Zoneforge could fix this without touching the zone content. */
  repairable: boolean;
  node_id: string;
  node_name: string;
}

export interface Analysis {
  zone: string;
  findings: Finding[] | null;
  repairable: number;
}

/**
 * Checks a zone for differences between intent and observation.
 *
 * Finds, among others, two writable copies of the same zone — the case
 * Zoneforge always only reports and never repairs on its own.
 */
export function analyseZone(id: string): Promise<Analysis> {
  return api.get<Analysis>(`/api/v1/zones/${id}/analyse`);
}

export function repairZone(id: string): Promise<{ operation: Operation }> {
  return api.post<{ operation: Operation }>(`/api/v1/zones/${id}/repair`);
}

export function repairMasters(id: string): Promise<{ operation: Operation }> {
  return api.post<{ operation: Operation }>(`/api/v1/zones/${id}/repair-masters`);
}

export function addSecondary(zoneId: string, nodeId: string): Promise<{ operation: Operation }> {
  return api.post<{ operation: Operation }>(`/api/v1/zones/${zoneId}/secondaries`, { node_id: nodeId });
}

export function removeSecondary(zoneId: string, nodeId: string, deleteData: boolean) {
  return api.delete(`/api/v1/zones/${zoneId}/secondaries/${nodeId}?delete_data=${deleteData}`);
}

export function promote(zoneId: string, nodeId: string, force: boolean) {
  return withStepUp(() =>
    api.post<{ operation: Operation }>(`/api/v1/zones/${zoneId}/promote`, {
      node_id: nodeId, force,
    }));
}

export async function getRegistrationData(zoneId: string, refresh = false): Promise<RegistrationData> {
  const suffix = refresh ? "?refresh=1" : "";
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(
        () => reject(new Error(t("registration.error.timeout"))),
        18_000,
      );
    });
    const result = await Promise.race([
      api.get<{ registration: RegistrationData }>(
        `/api/v1/zones/${encodeURIComponent(zoneId)}/registration${suffix}`),
      timeout,
    ]);
    return result.registration;
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

export async function listRecords(zoneId: string): Promise<RRset[]> {
  const result = await api.get<{ zone: { rrsets: RRset[] } }>(
    `/api/v1/zones/${encodeURIComponent(zoneId)}/records`);
  return result.zone.rrsets ?? [];
}

/**
 * Record types come from the backend, not from a list in the frontend. Two
 * maintained lists drift apart, and validation happens on the server anyway.
 */
export interface RecordEditorConfig {
  types: RecordTypeInfo[];
  defaultTtl: number;
}

export async function recordEditorConfig(): Promise<RecordEditorConfig> {
  const result = await api.get<{ types: RecordTypeInfo[]; default_ttl?: number }>("/api/v1/record-types");
  const configured = Number(result.default_ttl);
  return {
    types: result.types ?? [],
    defaultTtl: Number.isFinite(configured) && configured > 0 ? configured : 300,
  };
}

export async function listRecordTypes(): Promise<RecordTypeInfo[]> {
  return (await recordEditorConfig()).types;
}

/** A record set is deleted by writing it without contents. */
export function deleteRecord(zoneId: string, name: string, type: string) {
  return api.put(`/api/v1/zones/${encodeURIComponent(zoneId)}/rrset`, {
    name, type, ttl: 3600, contents: [],
  });
}

export function saveRecord(zoneId: string, input: {
  name: string; type: string; ttl: number; contents: string[];
  original_name?: string; original_type?: string; original_content?: string; append?: boolean;
}) {
  return api.put(`/api/v1/zones/${encodeURIComponent(zoneId)}/rrset`, input);
}

export function saveTXTRecordValue(
  zoneId: string, name: string, ttl: number, originalContent: string, content: string,
) {
  return saveRecord(zoneId, {
    name, type: "TXT", ttl, contents: [content], original_content: originalContent,
  });
}

export function deleteTXTRecordValue(zoneId: string, name: string, ttl: number, content: string) {
  return saveRecord(zoneId, {
    name, type: "TXT", ttl, contents: [], original_content: content,
  });
}

export function updateSOA(zoneId: string, input: SOASettings): Promise<{ status: string }> {
  return api.put<{ status: string }>(`/api/v1/zones/${encodeURIComponent(zoneId)}/soa`, input);
}

export function pushZone(zoneId: string): Promise<{ operation?: Operation; message?: string }> {
  return api.post(`/api/v1/zones/${encodeURIComponent(zoneId)}/push`);
}

export async function listClusters(): Promise<Cluster[]> {
  const result = await api.get<{ clusters: Cluster[] }>("/api/v1/clusters");
  return result.clusters ?? [];
}

export async function listNodes(): Promise<Node[]> {
  const result = await api.get<{ nodes: Node[] }>("/api/v1/nodes");
  return result.nodes ?? [];
}

export function adoptZone(name: string, clusterId: string) {
  return api.post("/api/v1/discovery/adopt", {
    name, cluster_id: clusterId, management_mode: "observed",
  });
}

// --- DNSSEC ----------------------------------------------------------------

export interface DNSSECView {
  state: string;
  ds_records: string[];
  parent_ds: string[];
  next_step: string;
  keys: { id: number; type: string; algorithm: string; active: boolean; ds: string[] }[];
}

export function getDnssec(zoneId: string): Promise<DNSSECView> {
  return api.get<DNSSECView>(`/api/v1/zones/${zoneId}/dnssec`);
}

export function enableDnssec(zoneId: string, algorithm?: string) {
  return api.post<{ next_step?: string; ds_records?: string[] }>(
    `/api/v1/zones/${zoneId}/dnssec`, algorithm ? { algorithm } : {});
}

export function disableDnssec(zoneId: string, force: boolean) {
  return withStepUp(() =>
    api.delete(`/api/v1/zones/${zoneId}/dnssec${force ? "?force=true" : ""}`));
}

export interface Rollover {
  id: string;
  state: string;
  new_key_ds: string;
  message: string;
  entered_state_at: string;
}

export function getRollover(zoneId: string) {
  return api.get<{ rollover: Rollover | null; next_action?: string }>(
    `/api/v1/zones/${zoneId}/rollover`);
}

export function startRollover(zoneId: string) {
  return api.post<{ rollover: Rollover; ds: string; next_action: string }>(
    `/api/v1/zones/${zoneId}/rollover`);
}

export function markDsSubmitted(zoneId: string) {
  return api.post<{ rollover: Rollover; next_action: string }>(
    `/api/v1/zones/${zoneId}/rollover/ds-submitted`);
}

export function completeRollover(zoneId: string, force: boolean) {
  return api.post<{ rollover: Rollover }>(
    `/api/v1/zones/${zoneId}/rollover/complete`, { force });
}

export function cancelRollover(zoneId: string) {
  return api.delete(`/api/v1/zones/${zoneId}/rollover`);
}

// --- Delegation and live check ---------------------------------------------

export interface LiveCheckResult {
  results: { node_name: string; address: string; ok: boolean; serial: number; message: string }[];
}

export function liveCheck(zoneId: string) {
  return api.get<LiveCheckResult>(`/api/v1/zones/${zoneId}/livecheck`);
}

export interface DelegationResult {
  zone: string;
  parent_nameservers: string[];
  expected_nameservers: string[];
  matches: boolean;
  message: string;
}

export function checkDelegation(zoneId: string) {
  return api.get<DelegationResult>(`/api/v1/zones/${zoneId}/delegation`);
}

// --- Snapshots -------------------------------------------------------------

export interface Snapshot {
  id: string;
  serial: number;
  rrset_count: number;
  source_node: string;
  created_at: string;
}

export async function listSnapshots(zoneId: string): Promise<Snapshot[]> {
  const result = await api.get<{ snapshots: Snapshot[] }>(`/api/v1/zones/${zoneId}/snapshots`);
  return result.snapshots ?? [];
}

export function takeSnapshot(zoneId: string) {
  return api.post<{ snapshot: Snapshot }>(`/api/v1/zones/${zoneId}/snapshots`);
}

// --- Import ----------------------------------------------------------------

export type ImportDiffAction = "create" | "update" | "unchanged" | "delete" | "write";

export interface ImportDiffItem {
  action: ImportDiffAction;
  name: string;
  type: string;
  ttl: number;
  contents: string[];
}

export interface ImportCounts {
  parsed_rrsets: number;
  parsed_records: number;
  importable_rrsets: number;
  create: number;
  update: number;
  unchanged: number;
  delete: number;
  skipped: number;
}

export interface ImportPreview {
  zone: string;
  origin: string;
  parsed: number;
  planned: { name: string; type: string; ttl: number; contents: string[] }[];
  diff: ImportDiffItem[];
  counts: ImportCounts;
  skipped: string[];
  warnings: string[];
  errors: string[];
  normalizations: string[];
  source_format: string;
  source_label: string;
  default_ttl: number;
  input_bytes: number;
  input_lines: number;
  parse_ms: number;
  primary_compare_ms: number;
  total_ms: number;
  replace_all_safe: boolean;
  comparison_available: boolean;
  can_apply: boolean;
  blocking_reasons: string[];
  preview_token: string;
  applied: boolean;
  note?: string;
}

export function importZoneFile(
  zoneId: string,
  content: string,
  apply: boolean,
  replaceAll: boolean,
  previewToken = "",
) {
  return api.post<ImportPreview>(`/api/v1/zones/${zoneId}/import`, {
    content,
    apply,
    replace_all: replaceAll,
    preview_token: previewToken,
  }, { timeoutMs: apply ? 60_000 : 30_000 });
}

export function setManagementMode(zoneId: string, mode: "managed" | "observed") {
  return api.post(`/api/v1/zones/${zoneId}/mode`, { management_mode: mode });
}

/**
 * Starts restoring all missing zones.
 *
 * The server answers with 202 and the operation ID: with twenty zones on
 * three nodes this takes minutes, and a waiting browser could not be told
 * apart from a hanging node.
 */
export function restoreAll() {
  return api.post<{ operation: Operation; note: string }>("/api/v1/zones/restore-all");
}

/** Polls a running operation. */
export async function getOperation(id: string): Promise<Operation> {
  const result = await api.get<{ operation: Operation }>(`/api/v1/operations/${id}`);
  return result.operation;
}

export interface BulkResult {
  /** Missing when the operation runs in the background. */
  succeeded?: number;
  total?: number;
  results?: { zone: string; ok: boolean; message: string }[];
  /** Set when the server moved the operation to the background. */
  operation?: Operation;
  note?: string;
}

export function bulk(zoneIds: string[], action: "refresh" | "snapshot" | "restore") {
  return api.post<BulkResult>("/api/v1/zones/bulk", { zone_ids: zoneIds, action });
}

/** Name servers must not be IP addresses - the same rule as on the server. */
export function validateNameserver(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;

  if (/^[0-9.]+$/.test(trimmed) || trimmed.includes(":")) {
    return t("zones.error.ns_is_ip", { value: trimmed });
  }
  if (!trimmed.replace(/\.$/, "").includes(".")) {
    return t("zones.error.ns_single_label", { value: trimmed });
  }
  return null;
}


// --- Access, cluster and TSIG per zone -------------------------------------

export interface ACLEntry {
  id: string;
  subject_type: "user" | "group";
  subject_id: string;
  subject_name: string;
  access: "manage" | "read" | "write";
}

export async function listZoneACL(zoneId: string): Promise<ACLEntry[]> {
  const result = await api.get<{ acl: ACLEntry[] | null }>(`/api/v1/zones/${zoneId}/acl`);
  return result.acl ?? [];
}

export function grantZoneAccess(zoneId: string, input: {
  subject_type: "user" | "group";
  subject_id: string;
  access?: "manage";
}) {
  return api.post(`/api/v1/zones/${zoneId}/acl`, input);
}

export function revokeZoneAccess(zoneId: string, aclId: string) {
  return api.delete(`/api/v1/zones/${zoneId}/acl/${aclId}`);
}

/** Moves a standalone zone into a cluster. */
export function moveToCluster(zoneId: string, clusterId: string) {
  return api.post<{ operation?: Operation }>(`/api/v1/zones/${zoneId}/cluster`, {
    cluster_id: clusterId,
  });
}

/** Assigns a TSIG key for transfers to the zone. */
export function assignTsig(zoneId: string, keyId: string) {
  return api.post<{ operation?: Operation }>(`/api/v1/zones/${zoneId}/tsig`, {
    key_id: keyId,
  });
}
