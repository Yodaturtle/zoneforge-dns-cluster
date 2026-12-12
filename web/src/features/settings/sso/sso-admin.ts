// Sign-in through an identity provider: types and small helpers of the
// settings form.

import { t } from "$lib/i18n";
import type { DirectoryStatus, LinkKind } from "$features/users/external-links";

export type ProviderType = "keycloak" | "entra" | "generic";

export interface Addresses {
  root: string;
  home: string;
  redirect: string;
  post_logout: string;
  web_origin: string;
  backchannel_logout: string;
  frontchannel_logout: string;
  local_login: string;
}

export interface CheckStep {
  ok: boolean;
  skipped: boolean;
  detail?: string;
}

export interface CheckResult {
  at: string;
  ok: boolean;
  discovery: CheckStep;
  client: CheckStep;
  directory?: DirectoryStatus;
  provider_logout_supported: boolean;
  backchannel_logout_supported: boolean;
  frontchannel_logout_supported: boolean;
}

export type SsoStatus = "not_configured" | "saved" | "active" | "active_check_failed";

export interface SsoConfig {
  mode: string;
  status: SsoStatus;
  provider: ProviderType;
  behavior: "redirect" | "button";
  provider_name: string;
  default_name: string;
  button_label: string;
  issuer: string;
  server_url: string;
  realm: string;
  tenant: string;
  client_id: string;
  client_secret_set: boolean;
  secret_expires_on: string;
  secret_expiry_warning: string;
  scopes: string;
  groups_claim: string;
  groups_base: string;
  roles_claim: string;
  client_roles_claim: string;
  username_claim: string;
  name_claim: string;
  email_claim: string;
  membership_sources: string;
  directory_enabled: boolean;
  directory_supported: boolean;
  directory_sync_minutes: number;
  access_policy: string;
  link_policy: string;
  auto_create: boolean;
  orphan_auto_delete: boolean;
  orphan_days: number;
  local_login_linked: boolean;
  keep_manual_rights: boolean;
  legacy_paths: boolean;
  recheck_minutes: number;
  max_session_hours: number;
  clock_skew_seconds: number;
  provider_logout: boolean;
  checked_at: string;
  check_ok: boolean;
  check_current: boolean;
  check?: CheckResult;
  login_tested_at: string;
  login_tested: boolean;
  managed: string[];
  public_url: string;
  addresses: Addresses;
  legacy_addresses: Addresses;
  local_administrator_available: boolean;
  linked_groups: number;
}

export interface Assignment {
  kind: LinkKind;
  value: string;
  include_children: boolean;
  external_id: string;
  missing: boolean;
  source: string;
  client_id: string;
  status: "linked" | "name" | "orphaned";
  group_ids: string[];
  groups: string[];
}

export interface LoginTestResult {
  at: string;
  ok: boolean;
  error?: string;
  subject: string;
  username: string;
  display_name: string;
  email: string;
  email_verified: boolean;
  claims: Record<string, unknown>;
  groups: string[];
  roles: string[];
  client_roles: string[];
  assignments: { kind: LinkKind; value: string; group: string }[];
  memberships: { id: string; name: string; system_admin: boolean; global_zone_access: boolean; zones: number }[];
  outcome: "existing" | "link" | "create" | "reject" | "";
  account: string;
  reason?: string;
}

export interface OrphanAccount {
  id: string;
  username: string;
  display_name: string;
  email: string;
  access_lost_at: string;
  access_lost_reason: string;
  last_login_at: string;
}

export interface ProvisionPerson {
  subject: string;
  username: string;
  display_name: string;
  email: string;
  status: "new" | "exists" | "link";
  account: string;
}

export const PROVIDERS: { id: ProviderType; label: string }[] = [
  { id: "keycloak", label: t("sso.provider.keycloak") },
  { id: "entra", label: t("sso.provider.entra") },
  { id: "generic", label: t("sso.provider.generic") },
];

/** Where a profile reads roles from; mirrors profileClaims in the server. */
export function profileClaims(provider: ProviderType): { roles: string; clientRoles: string } {
  if (provider === "entra") return { roles: "", clientRoles: "roles" };
  if (provider === "generic") return { roles: "", clientRoles: "" };
  return { roles: "realm_access.roles", clientRoles: "resource_access.{client}.roles" };
}

/** Switches the profile; role claims still at the old profile's values follow the new one. */
export function switchProfile(config: SsoConfig, next: ProviderType): void {
  if (config.provider === next) return;
  const before = profileClaims(config.provider);
  const after = profileClaims(next);
  if (config.roles_claim.trim() === before.roles) config.roles_claim = after.roles;
  if (config.client_roles_claim.trim() === before.clientRoles) config.client_roles_claim = after.clientRoles;
  config.provider = next;
}

export function statusLabel(status: SsoStatus): string {
  switch (status) {
    case "saved": return t("sso.status.saved_inactive");
    case "active": return t("common.state.active");
    case "active_check_failed": return t("sso.status.active_error");
    default: return t("sso.status.not_configured");
  }
}

export function statusTone(status: SsoStatus): string {
  switch (status) {
    case "active": return "ok";
    case "active_check_failed": return "critical";
    case "saved": return "warn";
    default: return "plain";
  }
}

/** Label of an entry per provider: Entra has app roles instead of client roles. */
export function kindName(kind: LinkKind | "", provider: ProviderType): string {
  switch (kind) {
    case "group": return t("users.field.group");
    case "role": return provider === "keycloak" ? t("sso.kind.realm_role") : t("users.field.role");
    case "client_role": return provider === "entra" ? t("sso.kind.app_role") : t("sso.kind.client_role");
    default: return "";
  }
}

/** Plural label of a kind, for headings over lists of values. */
export function kindPluralName(kind: LinkKind | "", provider: ProviderType): string {
  switch (kind) {
    case "group": return t("users.field.groups");
    case "role": return provider === "keycloak" ? t("sso.kind.realm_roles") : t("users.field.roles");
    case "client_role": return provider === "entra" ? t("sso.kind.app_roles") : t("sso.kind.client_roles");
    default: return "";
  }
}

export function assignmentStatusLabel(status: Assignment["status"]): string {
  switch (status) {
    case "linked": return t("sso.state.linked");
    case "orphaned": return t("sso.state.orphaned");
    default: return t("sso.state.name_only");
  }
}

export function assignmentStatusTone(status: Assignment["status"]): string {
  switch (status) {
    case "linked": return "ok";
    case "orphaned": return "critical";
    default: return "warn";
  }
}

/** Shorten long paths at the front: "…/area/group". The full path belongs in the title. */
export function shortPath(value: string, segments = 2): string {
  if (!value.startsWith("/")) return value;
  const parts = value.split("/").filter(Boolean);
  if (parts.length <= segments) return value;
  return "…/" + parts.slice(-segments).join("/");
}

export function orphanReason(reason: string): string {
  return reason === "directory" ? t("sso.state.deleted_in_directory") : t("sso.state.no_assignment");
}

export function provisionStatus(status: ProvisionPerson["status"]): string {
  switch (status) {
    case "exists": return t("sso.provision.exists");
    case "link": return t("sso.provision.will_link");
    default: return t("common.state.new");
  }
}

export function loginOutcome(result: LoginTestResult): string {
  switch (result.outcome) {
    case "existing": return t("sso.provision.existing_account", { account: result.account });
    case "link": return t("sso.provision.link_local", { account: result.account });
    case "create": return t("sso.provision.create_new", { account: result.account });
    case "reject": return result.reason === "sso_account_disabled"
      ? t("sso.provision.rejected_disabled")
      : result.reason === "sso_account_conflict"
        ? t("sso.provision.rejected_ambiguous")
        : t("sso.provision.rejected_no_access");
    default: return "";
  }
}

export interface SetupItem {
  label: string;
  /** Value to copy; missing for plain setting hints. */
  value?: string;
  /** Intended state of a setting, for example "on". */
  state?: string;
}

export interface SetupGroup {
  title: string;
  items: SetupItem[];
}

/** Checklist for the setup at the provider, with generated values. */
export function setupGroups(config: SsoConfig): SetupGroup[] {
  const a = config.addresses;
  if (config.provider === "entra") {
    const groups: SetupGroup[] = [
      {
        title: t("sso.setup.entra.app_registration"),
        items: [
          { label: t("sso.setup.entra.account_types"), state: t("sso.setup.entra.single_tenant") },
          { label: t("sso.setup.entra.web_redirect"), value: a.redirect },
          { label: t("sso.setup.entra.front_channel_url"), value: a.frontchannel_logout },
          { label: t("sso.setup.entra.client_secret"), state: t("sso.setup.entra.client_secret_state") },
        ],
      },
      {
        title: t("sso.setup.entra.token_config"),
        items: [
          { label: t("sso.setup.entra.groups_claim"), state: t("sso.setup.entra.groups_claim_value") },
          { label: t("sso.setup.entra.app_roles"), state: "optional" },
        ],
      },
      {
        title: t("sso.setup.entra.enterprise_app"),
        items: [{ label: t("sso.setup.entra.assignment_required"), state: "Ja" }],
      },
      {
        title: t("sso.setup.entra.delegated_permissions"),
        items: [{ label: t("sso.setup.entra.graph"), value: "openid profile email" }],
      },
    ];
    if (config.directory_enabled) {
      groups.push({
        title: t("sso.setup.entra.application_permissions"),
        items: [
          { label: t("users.field.groups"), value: "Group.Read.All" },
          { label: t("sso.setup.entra.app_roles"), value: "Application.Read.All" },
          { label: t("sso.setup.entra.extra_permissions_for"), value: "GroupMember.Read.All User.Read.All" },
        ],
      });
    }
    return groups;
  }

  if (config.provider === "generic") {
    return [{
      title: t("sso.setup.client_at_provider"),
      items: [
        { label: t("sso.setup.redirect_uri"), value: a.redirect },
        { label: t("sso.field.post_logout_redirect"), value: a.post_logout },
        { label: t("sso.setup.backchannel_url"), value: a.backchannel_logout },
        { label: t("sso.setup.frontchannel_url"), value: a.frontchannel_logout },
      ],
    }];
  }

  const groups: SetupGroup[] = [
    {
      title: t("sso.setup.keycloak.client_settings"),
      items: [
        { label: t("sso.setup.keycloak.root_url"), value: a.root },
        { label: t("sso.setup.keycloak.home_url"), value: a.home },
        { label: t("sso.setup.keycloak.valid_redirect_uris"), value: a.redirect },
        { label: t("sso.setup.keycloak.valid_post_logout_uris"), value: a.post_logout },
        { label: t("sso.setup.keycloak.web_origins"), value: a.web_origin },
        { label: t("sso.setup.keycloak.admin_url"), state: t("sso.setup.keycloak.leave_empty") },
        { label: t("sso.setup.keycloak.backchannel_logout_url"), value: a.backchannel_logout },
        { label: t("sso.setup.keycloak.backchannel_session_required"), state: t("common.state.on") },
        { label: t("sso.setup.keycloak.front_channel_logout"), state: t("common.state.off") },
      ],
    },
    {
      title: t("sso.setup.keycloak.capabilities"),
      items: [
        { label: t("sso.setup.keycloak.client_type"), state: t("sso.setup.keycloak.openid_connect") },
        { label: t("sso.setup.keycloak.client_authentication"), state: t("common.state.on") },
        { label: t("sso.setup.keycloak.standard_flow"), state: t("common.state.on") },
        { label: t("sso.setup.keycloak.direct_access_grants"), state: t("common.state.off") },
        { label: t("sso.setup.keycloak.implicit_flow"), state: t("common.state.off") },
        { label: t("sso.setup.keycloak.service_accounts"), state: config.directory_enabled ? t("common.state.on") : t("common.state.off") },
        { label: t("sso.setup.keycloak.pkce"), state: "S256" },
      ],
    },
    {
      title: t("sso.setup.keycloak.mapper"),
      items: [
        { label: t("sso.setup.keycloak.group_mapper"), value: config.groups_claim || "groups" },
        { label: t("sso.setup.keycloak.full_group_path"), state: t("common.state.on") },
        { label: t("sso.setup.keycloak.add_to"), state: t("sso.setup.keycloak.add_to_value") },
      ],
    },
  ];
  if (config.directory_enabled) {
    // Measured against Keycloak 26.8: groups need view-users (query-groups
    // alone returns an empty list), the own client roles need no view-clients,
    // only the read right on this one client.
    groups.push({
      title: t("sso.setup.keycloak.service_account_readonly"),
      items: [
        { label: t("sso.setup.keycloak.client_scope"), value: "kc-admin-api" },
        { label: t("sso.setup.keycloak.for_groups"), value: "view-users" },
        { label: t("sso.setup.keycloak.for_realm_roles"), value: "view-realm" },
        { label: t("sso.setup.keycloak.own_client_roles"), value: "query-clients" },
        { label: t("sso.setup.keycloak.read_own_client"), state: t("sso.setup.keycloak.permission_only_for", { client: config.client_id || "…" }) },
        { label: t("sso.setup.keycloak.full_scope_off"), state: t("sso.setup.keycloak.assign_roles_in_scope") },
      ],
    });
  }
  return groups;
}
