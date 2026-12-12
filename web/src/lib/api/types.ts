// Data types of the Zoneforge API.
//
// They describe what the server actually returns. Fields the frontend does
// not use are deliberately not listed: a type that contains everything says
// nothing about what is needed.

export type DNSRole = "primary" | "secondary";

export type ObservedState = "present" | "missing" | "unreachable" | "unknown";

export interface Placement {
  node_id: string;
  node_name: string;
  role: DNSRole;
  observed_state: ObservedState;
  observed_role: string;
  observed_serial: number;
  last_observed_at: string;
  /**
   * Unix time of the last successful SOA query at the primary. Set only for
   * secondaries; 0 means it never succeeded.
   */
  observed_last_check: number;
  transfer_address?: string;
}

/**
 * The states internal/dns/dnssec actually returns. Keep in sync with the
 * backend; the contract test checks it.
 */
export type DNSSECState =
  | "unsigned"
  | "signed_local_only"
  | "waiting_for_parent_ds"
  | "secure"
  | "ds_mismatch"
  | "broken";

export interface Zone {
  id: string;
  name: string;
  description: string;
  cluster_id: string;
  cluster_name?: string;
  management_mode: "managed" | "observed";
  dnssec_state: DNSSECState;
  missing_since: string;
  in_sync: boolean;
  infrastructure_hidden?: boolean;
  placements: Placement[];
  created_at: string;
  updated_at: string;
  remote?: boolean;
  remote_instance_name?: string;
  remote_origin_instance_uuid?: string;
  remote_stale?: boolean;
  remote_last_sync?: string;
  remote_revision?: string;
  remote_connection_status?: string;
  remote_available?: boolean;
  /** True when the signed-in actor may manage this zone. */
  can_manage?: boolean;
}

export interface Node {
  id: string;
  name: string;
  description: string;
  api_url: string;
  server_id: string;
  transfer_address: string;
  /** Fixed address that bypasses name resolution for this node. */
  dial_address: string;
  /** Certificate Zoneforge trusts for this node. */
  ca_certificate: string;
  /** Available only within a cluster, not for standalone zones. */
  /**
   * "standalone" or "cluster". Derived from membership, not stored - a node
   * is either in a cluster or not.
   */
  mode: "standalone" | "cluster";
  cluster_id: string;
  cluster_name: string;
  /** "primary" or "secondary"; empty for standalone. */
  cluster_role: string;
  verify_tls: boolean;
  color: string;
  status: string;
  status_message: string;
  last_checked_at: string;
  /** Whether Zoneforge talks to the node. Saving does not switch it on. */
  active: boolean;
  connection_status: "not_configured" | "saved_inactive" | "active" | "active_check_failed";
  /** PowerDNS daemon version reported by the node API. */
  pdns_version?: string;
  /** Legacy frontend alias kept for cached/older federation payloads. */
  version?: string;
  remote?: boolean;
  remote_instance_name?: string;
  remote_origin_instance_uuid?: string;
  remote_stale?: boolean;
  remote_last_sync?: string;
  remote_connection_status?: string;
  remote_available?: boolean;
}

export interface Cluster {
  id: string;
  name: string;
  description: string;
  color: string;
  node_ids: string[];
  primary_node_id: string;
  default_nameservers: string;
  tsig_key_id?: string;
  remote?: boolean;
  remote_instance_name?: string;
  remote_origin_instance_uuid?: string;
  remote_stale?: boolean;
  remote_last_sync?: string;
  remote_connection_status?: string;
  remote_available?: boolean;
}

export interface OperationStep {
  position: number;
  name: string;
  node_name: string;
  status: string;
  message: string;
}

export interface Operation {
  id: string;
  type: string;
  object_type: string;
  object_id: string;
  object_label: string;
  status: "running" | "succeeded" | "partial" | "failed";
  message: string;
  actor_name: string;
  started_at: string;
  finished_at: string;
  steps?: OperationStep[];
}

/**
 * A record set exactly as GET /api/v1/nodes/{id}/zones/{zone} returns it.
 *
 * `relative` is the notation for the interface: the apex appears as `@`,
 * everything else without the zone name. The FQDN is in `name` and is only
 * used where it is really meant.
 */
export interface RRset {
  name: string;
  relative: string;
  type: string;
  ttl: number;
  contents: string[];
  disabled: boolean;
}

/**
 * A record type as GET /api/v1/record-types returns it.
 *
 * The list comes from the backend, because validation happens there. Two
 * maintained lists drift apart, and the second one would then be wrong.
 */
export interface RecordTypeInfo {
  name: string;
  label: string;
  hint: string;
  /** Several values of the same type at one name make sense. */
  multiple: boolean;
}

export interface CurrentUser {
  id: string;
  username: string;
  display_name: string;
  /** Legacy fields kept while older API clients are phased out. */
  role?: string;
  is_global_admin?: boolean;
  system_admin: boolean;
  global_zone_access: boolean;
  totp_enabled: boolean;
  /** Language the account chose; empty follows the installation. */
  language?: string;
  /**
   * Number of stored passkeys. A passkey is a second factor - and a stronger
   * one than TOTP, because it cannot be phished on an imitated domain.
   */
  passkey_count: number;
  csrf_token: string;

  /** "local" or "sso": who owns the identity of this account. */
  auth_source?: string;
  /** How this session was created: "password", "passkey" or "sso". */
  auth_method?: string;
  /** User name, display name and e-mail are set centrally. */
  profile_managed?: boolean;
  /** The account may have and use a local password. */
  local_credentials?: boolean;
  identity_provider_name?: string;
  /** A confirmation can happen through single sign-on. */
  identity_provider_stepup?: boolean;
}

/** What the sign-in page may know about single sign-on. */
export interface SsoInfo {
  enabled: boolean;
  /** "disabled", "optional" (button) or "enforced" (redirect). */
  mode: string;
  provider_name: string;
  button_label: string;
}

export interface MetricBucket {
  at: string;
  ratio: number;
  samples: number;
  failures: number;
  latency_ms: number;
  latency_samples: number;
}

export interface NodeMetrics {
  subject_id: string;
  subject_name: string;
  availability: number;
  samples: number;
  failures: number;
  latency_ms: number;
  latency_at: string;
  latency_available: boolean;
  current_downtime_started_at?: string;
  current_downtime_seconds?: number;
  current_downtime_approximate?: boolean;
  strip?: number[];
}


export interface NodeDowntime {
  started_at: string;
  ended_at?: string;
  duration_seconds: number;
  ongoing: boolean;
  status: string;
  message: string;
  start_approximate?: boolean;
}

export interface NodeMetricSeries {
  subject_id: string;
  subject_name: string;
  buckets: MetricBucket[];
}

export interface PowerDNSTrafficBucket {
  at: string;
  udp_queries: number;
  tcp_queries: number;
}

export interface InstanceStatus {
  version: string;
  instance_name: string;
  setup_required: boolean;
  /** Language of the installation and the language packs it offers. */
  language?: string;
  languages?: string[];
  password_reset_available?: boolean;
  /** The instance supports passkeys (its public address is suitable). */
  passkeys_available?: boolean;
  /** The sign-in page asks for a passkey on its own when it opens. */
  passkey_prompt?: boolean;
  sso?: SsoInfo;
}

export interface DashboardCounts {
  nodes: number;
  nodes_healthy: number;
  zones: number;
  zones_in_sync: number;
  clusters: number;
  zones_signed: number;
  zones_observed: number;
  placements: number;
}

export interface DashboardNode {
  id: string;
  name: string;
  status: string;
  last_checked_at: string;
}

export interface DashboardData {
  counts: DashboardCounts;
  nodes: DashboardNode[];
  node_problems: { id: string; name: string; status: string; message: string }[];
  secret_notices?: { source: "sso" | "mail" | "mail_account"; expires_on: string }[];
  zone_problems: { id: string; name: string; problems: string[] }[];
  recent_operations: Operation[];
  checks: Record<string, string>;
}

export interface RecordValueTemplate {
  id: string;
  name: string;
  type: string;
  value: string;
  source: string;
  read_only: boolean;
  created_at?: string;
  updated_at?: string;
}

export interface RecordSetTemplateItem {
  name: string;
  type: string;
  ttl: number;
  values: string[];
  enabled: boolean;
}

export interface RecordSetTemplate {
  id: string;
  name: string;
  description: string;
  items: RecordSetTemplateItem[];
  variables: string[];
  source: string;
  read_only: boolean;
  created_at?: string;
  updated_at?: string;
}

export interface TemplateCatalog {
  values: RecordValueTemplate[];
  sets: RecordSetTemplate[];
  remote_available?: boolean;
  remote_error?: string;
}

export interface GlobalRecord {
  zone_id: string;
  zone: string;
  remote: boolean;
  remote_instance?: string;
  name: string;
  type: string;
  ttl: number;
  value: string;
  values: string[];
  can_manage: boolean;
}


export interface RegistrationEvent {
  action: string;
  date: string;
}

export interface RegistrationContact {
  roles: string[];
  handle?: string;
  registrar_id?: string;
  name?: string;
  organization?: string;
  email?: string;
  phone?: string;
  address?: string;
}

export interface RegistrationData {
  requested_domain: string;
  domain: string;
  unicode_domain?: string;
  source_url: string;
  source_kind?: string;
  rdap_server: string;
  status: string[];
  nameservers: string[];
  events: RegistrationEvent[];
  registrar?: RegistrationContact;
  contacts: RegistrationContact[];
  notices: string[];
  dnssec: boolean;
  redacted: boolean;
  retrieved_at: string;
  stale?: boolean;
  lookup_warning?: string;
}



export interface NodeContentZone {
  name: string;
  role: string;
  serial: number;
  dnssec: boolean;
  masters: string[];
  managed: boolean;
  rrsets: RRset[];
  error?: string;
}

export interface NodeContents {
  node: Node;
  zones: NodeContentZone[];
  zone_count: number;
  record_count: number;
  unmanaged_zone_count: number;
  unreadable_zone_count: number;
}
