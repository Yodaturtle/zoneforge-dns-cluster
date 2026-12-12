// API calls for nodes and clusters.

import { t } from "$lib/i18n";
import { api, withStepUp } from "$lib/api/client";
import type { Cluster, Node, NodeContents, NodeDowntime, Operation } from "$lib/api/types";

export async function listNodes(signal?: AbortSignal): Promise<Node[]> {
  const result = await api.get<{ nodes: Node[] }>("/api/v1/nodes", { timeoutMs: 10_000, signal });
  return result.nodes ?? [];
}

export async function getNode(id: string, signal?: AbortSignal): Promise<Node> {
  const result = await api.get<{ node: Node }>(`/api/v1/nodes/${id}`, { timeoutMs: 10_000, signal });
  return result.node;
}

export interface NodeInput {
  name: string;
  api_url: string;
  api_key?: string;
  server_id?: string;
  transfer_address: string;
  dial_address?: string;
  ca_certificate?: string;
  description?: string;
  verify_tls?: boolean;
}

export interface Certificate {
  id: string;
  name: string;
  subject: string;
  names: string[];
  fingerprint: string;
  not_before: string;
  not_after: string;
  certificate: string;
  created_at: string;
  created_by: string;
  expires_in_days: number;
}

export async function listCertificates(): Promise<Certificate[]> {
  const result = await api.get<{ certificates: Certificate[] }>("/api/v1/certificates");
  return result.certificates ?? [];
}

export interface CreateCertificateInput {
  name: string;
  common_name: string;
  extra_names?: string[];
  ip_addresses?: string[];
  valid_days?: number;
}

/**
 * Creates a self-signed certificate for the proxy in front of a node's API
 * and stores it.
 *
 * A publicly issued certificate would be of no use here: there is exactly one
 * client, and that is Zoneforge itself. What is missing is encryption, not
 * third-party trust.
 */
export function createCertificate(input: CreateCertificateInput) {
  return api.post<{ certificate: Certificate; private_key: string }>(
    "/api/v1/certificates", input);
}

export function deleteCertificate(id: string) {
  return api.delete(`/api/v1/certificates/${id}`);
}

/** Download address. The browser downloads without parsing on our side. */
export function certificateDownloadUrl(id: string, part: "cert" | "key"): string {
  return `/api/v1/certificates/${id}/download?part=${part}`;
}

export function createNode(input: NodeInput) {
  return api.post<{ node: Node }>("/api/v1/nodes", input);
}

export function updateNode(id: string, input: Partial<NodeInput>) {
  return api.patch<{ node: Node; selftest?: SelftestResult }>(`/api/v1/nodes/${id}`, input);
}

/**
 * Switches a node on or off. Switching on checks the connection first; a
 * failed check leaves the node saved but switched off and is reported as an
 * ApiError with code "node_check_failed" whose payload holds the check.
 */
export function setNodeActive(id: string, active: boolean) {
  return api.post<{ node: Node; selftest: SelftestResult | null }>(`/api/v1/nodes/${id}/active`, { active }, { timeoutMs: 30_000 });
}

export function deleteNode(id: string) {
  return withStepUp(() => api.delete(`/api/v1/nodes/${id}`));
}

export interface Reachability {
  address: string;
  family: "ipv4" | "ipv6" | "";
  udp: boolean;
  tcp: boolean;
  udp_message: string;
  tcp_message: string;
  latency_ms: number;
}

export interface SelftestResult {
  ok: boolean;
  status: string;
  message: string;
  pdns_version: string;
  zone_count: number;
  /** Configuration hints Zoneforge cannot change itself. */
  findings: string[] | null;
  /** Reachability over port 53, per address and protocol. */
  reachability: Reachability[] | null;
}

export function selftest(id: string, signal?: AbortSignal) {
  return api.post<{ selftest: SelftestResult }>(`/api/v1/nodes/${id}/selftest`, {}, { timeoutMs: 15_000, signal });
}

export function getNodeContents(id: string, signal?: AbortSignal) {
  return api.get<NodeContents>(`/api/v1/nodes/${id}/contents`, { timeoutMs: 30_000, signal });
}

export function getNodeDowntimes(id: string, hours = 24 * 30, signal?: AbortSignal) {
  return api.get<{ available: boolean; hours: number; current: NodeDowntime | null; incidents: NodeDowntime[] }>(
    `/api/v1/nodes/${id}/downtimes?hours=${hours}`, { timeoutMs: 10_000, signal });
}

export async function listClusters(signal?: AbortSignal): Promise<Cluster[]> {
  const result = await api.get<{ clusters: Cluster[] }>("/api/v1/clusters", { timeoutMs: 10_000, signal });
  return result.clusters ?? [];
}


export async function listRemoteInfrastructure(): Promise<{ nodes: Node[]; clusters: Cluster[] }> {
  const result = await api.get<{ nodes: Node[]; clusters: Cluster[] }>("/api/v1/zones/placement-targets");
  return {
    nodes: (result.nodes ?? []).filter((entry) => entry.remote === true),
    clusters: (result.clusters ?? []).filter((entry) => entry.remote === true),
  };
}

export async function refreshRemoteInfrastructure(): Promise<{ nodes: Node[]; clusters: Cluster[] }> {
  await api.get("/api/v1/zones?refresh_remote=1");
  return listRemoteInfrastructure();
}

export async function getCluster(id: string): Promise<Cluster> {
  const result = await api.get<{ cluster: Cluster }>(`/api/v1/clusters/${id}`);
  return result.cluster;
}

export function createCluster(name: string, description: string) {
  return api.post<{ cluster: Cluster }>("/api/v1/clusters", { name, description });
}

export function updateCluster(id: string, input: {
  name?: string; description?: string;
  primary_node_id?: string; default_nameservers?: string;
}) {
  return api.patch<{ cluster: Cluster }>(`/api/v1/clusters/${id}`, input);
}

export function deleteCluster(id: string) {
  return api.delete(`/api/v1/clusters/${id}`);
}

export function addClusterNode(clusterId: string, nodeId: string) {
  return api.post<{ cluster: Cluster; operation?: Operation; note?: string }>(
    `/api/v1/clusters/${clusterId}/nodes`, { node_id: nodeId });
}

export function removeClusterNode(clusterId: string, nodeId: string) {
  return api.delete(`/api/v1/clusters/${clusterId}/nodes/${nodeId}`);
}

/**
 * A private transfer address only works when all nodes are on the same
 * network. Otherwise the zone transfer times out with nothing pointing at the
 * cause.
 */
export function transferAddressWarning(address: string, nodes: Node[]): string | null {
  const trimmed = address.trim();
  if (!trimmed) return null;

  const isPrivate = /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)/.test(trimmed);
  if (!isPrivate) return null;

  const hasPublicNode = nodes.some((node) => {
    try {
      const host = new URL(node.api_url).hostname;
      return /^\d+\.\d+\.\d+\.\d+$/.test(host)
        && !/^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)/.test(host);
    } catch {
      return false;
    }
  });

  if (!hasPublicNode) return null;

  return t("nodes.transfer_address.private_warning");
}


/** Checks a cluster without changing DNS data. */
export function checkCluster(id: string) {
  return api.post<{ operation: Operation }>(`/api/v1/clusters/${id}/check`);
}


/**
 * Checks what adding a node would mean. Changes nothing.
 *
 * Important for a standalone node with zones of its own: they are moved into
 * the cluster on joining and then deleted there. That belongs on the screen
 * beforehand.
 */
export interface JoinPreview {
  node_id: string;
  node_name: string;
  cluster_id: string;
  cluster_name: string;
  own_zones: { name: string; role: string; serial: number }[] | null;
  conflicts: { name: string; role: string; serial: number }[] | null;
  already_cluster: string[] | null;
  blockers: string[] | null;
}

export async function previewJoin(clusterId: string, nodeId: string): Promise<JoinPreview> {
  const result = await api.post<{ preview: JoinPreview }>(
    `/api/v1/clusters/${clusterId}/join/preview`, { node_id: nodeId });
  return result.preview;
}

export function joinCluster(clusterId: string, nodeId: string, adoptZones: boolean) {
  return withStepUp(() =>
    api.post<{ operation: Operation }>(`/api/v1/clusters/${clusterId}/join`, {
      node_id: nodeId, adopt_zones: adoptZones,
    }));
}

/** Switches the transfer protection of a cluster. */
export function setClusterTSIG(clusterId: string, input: {
  enabled: boolean;
  key_id?: string;
  name?: string;
}) {
  return api.post<{ key_id?: string; operation?: Operation; note?: string; problems?: string[] }>(
    `/api/v1/clusters/${clusterId}/tsig`, input);
}

/** Restores the intended state of a cluster. */
export function synchroniseCluster(id: string) {
  return api.post<{ operation: Operation }>(`/api/v1/clusters/${id}/synchronise`);
}


// --- Transitions between standalone and cluster ---------------------------

export interface LeavePreview {
  node_id: string;
  node_name: string;
  cluster_id: string;
  cluster_name: string;
  /** The primary cannot leave without a change of primary first. */
  is_primary: boolean;
  cluster_zones: string[] | null;
  /** Zones of foreign origin. They stay where they are in every case. */
  foreign_zones: string[] | null;
  blockers: string[] | null;
}

export async function previewLeave(nodeId: string): Promise<LeavePreview> {
  const result = await api.post<{ preview: LeavePreview }>(
    `/api/v1/nodes/${nodeId}/leave-cluster/preview`);
  return result.preview;
}

/**
 * Ends the cluster membership.
 *
 * removeZones deletes the cluster zones on this node. That is safe: they are
 * secondary copies, the original lives on the primary.
 */
export function leaveCluster(nodeId: string, removeZones: boolean) {
  return withStepUp(() =>
    api.post<{ operation: Operation }>(`/api/v1/nodes/${nodeId}/leave-cluster`, {
      remove_zones: removeZones,
    }));
}

/**
 * Turns a standalone node into the primary of a new cluster and takes over
 * its zones as cluster zones.
 *
 * Nothing is moved or deleted — the zones already are where they belong.
 * Zoneforge only manages them as cluster zones from now on.
 */
export function promoteToCluster(nodeId: string, input: {
  cluster_name: string;
  description?: string;
  nameservers?: string;
}) {
  return api.post<{ operation: Operation }>(
    `/api/v1/nodes/${nodeId}/promote-to-cluster`, input);
}
