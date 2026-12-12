<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { t, locale } from "$lib/i18n";
  import { api, withStepUp } from "$lib/api/client";
  import { auth } from "$lib/auth/auth.store.svelte";
  import { router } from "$lib/navigation/router.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import { federationApi, type ExternalGroup, type ExternalIdentity, type FederationCredential } from "$features/federation/federation.api";

  import PageHeader from "$lib/components/PageHeader.svelte";
  import SearchField from "$lib/components/SearchField.svelte";
  import Tabs from "$lib/components/Tabs.svelte";
  import StatusBadge from "$lib/components/StatusBadge.svelte";
  import TimeAgo from "$lib/components/TimeAgo.svelte";
  import EmptyState from "$lib/components/EmptyState.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import Modal from "$lib/components/Modal.svelte";
  import ConfirmDialog from "$lib/components/ConfirmDialog.svelte";
  import Field from "$lib/components/Field.svelte";
  import ExternalLinksEditor from "./ExternalLinksEditor.svelte";
  import {
    kindLabel, linksFromRows, rowsFromLinks, unresolvedRows,
    type Directory, type DirectoryEntry, type ExternalLink, type LinkRow,
  } from "./external-links";

  interface Props {
    tab: string;
  }

  let { tab }: Props = $props();

  interface User {
    id: string;
    username: string;
    display_name: string;
    email: string;
    system_admin: boolean;
    global_zone_access: boolean;
    effective_system_admin: boolean;
    effective_global_zone_access: boolean;
    disabled: boolean;
    totp_enabled: boolean;
    passkey_count: number;
    last_login_at: string;
    /** "sso": identity and groups come from single sign-on. */
    auth_source?: string;
    /** Set when a central account no longer has access. */
    access_lost_at?: string;
    access_lost_reason?: string;
    /** Rights of this account come from assignments only. */
    rights_managed?: boolean;
  }

  interface Group {
    id: string;
    name: string;
    description?: string;
    system_admin: boolean;
    global_zone_access: boolean;
    member_ids: string[];
    zone_ids?: string[];
    /** Groups and roles of the identity provider the memberships follow. */
    external_links?: ExternalLink[];
  }



  interface AccessProfile {
    system_admin: boolean;
    global_zone_access: boolean;
    effective_system_admin: boolean;
    effective_global_zone_access: boolean;
    zone_ids: string[];
  }

  interface AccessZone {
    id: string;
    name: string;
    remote: boolean;
    source: string;
  }

  interface RemoteController {
    instance_uuid: string;
    name: string;
    credential_ids: string[];
  }

  let users = $state<User[]>([]);
  let groups = $state<Group[]>([]);
  let remoteUsers = $state<ExternalIdentity[]>([]);
  let remoteGroups = $state<ExternalGroup[]>([]);
  let incomingCredentials = $state<FederationCredential[]>([]);
  let loading = $state(true);
  let busy = $state(false);
  let filter = $state("");

  let userModalOpen = $state(false);
  let username = $state("");
  let displayName = $state("");
  let email = $state("");
  let password = $state("");

  let editUserOpen = $state(false);
  let editUserID = $state("");
  let editUsername = $state("");
  let editDisplayName = $state("");
  let editEmail = $state("");
  let editPassword = $state("");
  let editTOTPEnabled = $state(false);
  let editPasskeyCount = $state(0);
  let mfaResetConfirmOpen = $state(false);
  let deleteUserConfirmOpen = $state(false);
  let deleteUserID = $state("");
  let deleteUserLabel = $state("");
  let editIsSelf = $derived(editUserID !== "" && editUserID === auth.user?.id);

  let groupModalOpen = $state(false);
  let groupName = $state("");
  let groupDescription = $state("");
  let groupLinkRows = $state<LinkRow[]>([]);

  // Single sign-on: a group follows groups and roles of the identity
  // provider. They are chosen from its directory; if it cannot be read, the
  // values reported at sign-ins are offered.
  let ssoEnabled = $derived(auth.instance?.sso?.enabled ?? false);
  let providerName = $derived(auth.instance?.sso?.provider_name || t("terms.identity_provider"));
  let directoryEntries = $state<DirectoryEntry[]>([]);
  let editIsExternal = $state(false);
  let unlinkConfirmOpen = $state(false);
  let linkModalOpen = $state(false);
  let linkGroupID = $state("");
  let linkGroupName = $state("");
  let linkRows = $state<LinkRow[]>([]);

  function isExternal(user: User | undefined): boolean {
    return user?.auth_source === "sso";
  }

  function followsProvider(group: Group): boolean {
    return (group.external_links?.length ?? 0) > 0;
  }

  function openLink(group: Group) {
    linkGroupID = group.id;
    linkGroupName = group.name;
    linkRows = rowsFromLinks(group.external_links);
    linkModalOpen = true;
  }

  /** Reports rows containing something that was not chosen. */
  function linksComplete(rows: LinkRow[]): boolean {
    if (unresolvedRows(rows).length === 0) return true;
    toasts.error(t("users.links.unchosen_error"));
    return false;
  }

  async function saveLink() {
    if (!linksComplete(linkRows)) return;
    const links = linksFromRows(linkRows);
    busy = true;
    try {
      await api.put(`/api/v1/groups/${linkGroupID}/external`, { links });
      toasts.ok(links.length > 0 ? t("sso.assignment.saved") : t("sso.assignment.removed"));
      linkModalOpen = false;
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("sso.assignment.save_failed"));
    } finally {
      busy = false;
    }
  }

  async function unlinkEditedUser() {
    busy = true;
    try {
      await withStepUp(() => api.delete(`/api/v1/users/${editUserID}/external`));
      toasts.ok(t("users.unlink.done"));
      unlinkConfirmOpen = false;
      editUserOpen = false;
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("users.unlink.failed"));
    } finally {
      busy = false;
    }
  }

  let accessModalOpen = $state(false);
  let accessKind = $state<"user" | "group">("user");
  let accessID = $state("");
  let accessLabel = $state("");
  let accessProfile = $state<AccessProfile | null>(null);
  let accessSystemAdmin = $state(false);
  // For a central account whose rights come from assignments only, the two
  // global rights cannot be set by hand.
  let accessRightsManaged = $derived(accessKind === "user" &&
    Boolean(users.find((user) => user.id === accessID)?.rights_managed));
  let accessGlobalZones = $state(false);
  let accessEffectiveSystemAdmin = $state(false);
  let accessEffectiveGlobalZones = $state(false);
  let accessZones = $state<AccessZone[]>([]);
  let accessZoneFilter = $state("");
  let selectedZones = $state<Set<string>>(new Set());
  let remoteSources = $state<string[]>([]);

  let remoteAccessModalOpen = $state(false);
  let remoteAccessKind = $state<"user" | "group">("user");
  let remoteAccessID = $state("");
  let remoteAccessLabel = $state("");
  let remoteAccessGlobal = $state(false);
  let remoteAccessZones = $state<AccessZone[]>([]);
  let remoteSelectedZones = $state<Set<string>>(new Set());
  let remoteCurrentZoneAccess = $state<Record<string, string>>({});
  let remoteAccessZoneFilter = $state("");

  function matches(...fields: (string | undefined)[]): boolean {
    const needle = filter.trim().toLowerCase();
    if (!needle) return true;
    return fields.some((field) => (field ?? "").toLowerCase().includes(needle));
  }

  const stopRowClick = (event: Event) => event.stopPropagation();

  const userSort = new TableSort<User>({
    account: (user) => user.display_name || user.username,
    permissions: (user) => userAccessLabel(user),
    status: (user) => user.disabled,
    security: (user) => (user.totp_enabled ? 1 : 0) + (user.passkey_count > 0 ? 1 : 0),
    login: (user) => user.last_login_at,
  }, "", ["login"]);
  const groupSort = new TableSort<Group>({
    name: (group) => group.name,
    permissions: (group) => groupAccessLabel(group),
    members: (group) => group.member_ids.length,
  });
  const remoteUserSort = new TableSort<ExternalIdentity>({
    name: (identity) => identity.display_name || identity.username,
    status: (identity) => !identity.active,
  });
  const remoteGroupSort = new TableSort<ExternalGroup>({
    name: (group) => group.name,
    access: (group) => remoteGroupAccessLabel(group),
    status: (group) => !group.active,
  });

  let visibleUsers = $derived(userSort.apply(users.filter((u) => matches(
    u.username,
    u.display_name,
    u.email,
    u.effective_system_admin ? t("users.role.system_admin") : "",
    u.effective_global_zone_access ? t("zones.filter.all") : t("users.access.selected_zones"),
  ))));
  let visibleGroups = $derived(groupSort.apply(groups.filter((g) => matches(g.name, g.description))));
  let visibleAccessZones = $derived.by(() => {
    const needle = accessZoneFilter.trim().toLowerCase();
    if (!needle) return accessZones;
    return accessZones.filter((zone) =>
      zone.name.toLowerCase().includes(needle) || zone.source.toLowerCase().includes(needle));
  });

  let remoteControllers = $derived.by(() => {
    const grouped = new Map<string, RemoteController>();
    for (const credential of incomingCredentials) {
      if (credential.revoked || !credential.peer_instance_uuid) continue;
      const existing = grouped.get(credential.peer_instance_uuid);
      if (existing) {
        existing.credential_ids.push(credential.id);
        if (!existing.name && credential.peer_name) existing.name = credential.peer_name;
      } else {
        grouped.set(credential.peer_instance_uuid, {
          instance_uuid: credential.peer_instance_uuid,
          name: credential.peer_name || credential.name || t("federation.remote_instance"),
          credential_ids: [credential.id],
        });
      }
    }
    return [...grouped.values()].sort((a, b) => a.name.localeCompare(b.name, locale()));
  });

  let visibleRemoteAccessZones = $derived.by(() => {
    const needle = remoteAccessZoneFilter.trim().toLowerCase();
    if (!needle) return remoteAccessZones;
    return remoteAccessZones.filter((zone) => zone.name.toLowerCase().includes(needle));
  });

  function routedThrough(routes: { credential_id: string }[], controller: RemoteController): boolean {
    const ids = new Set(controller.credential_ids);
    return routes.some((route) => ids.has(route.credential_id));
  }

  function controllerRemoteUsers(controller: RemoteController): ExternalIdentity[] {
    return remoteUserSort.apply(remoteUsers.filter((identity) => routedThrough(identity.routes ?? [], controller)
      && matches(identity.username, identity.display_name, identity.email)));
  }

  function controllerRemoteGroups(controller: RemoteController): ExternalGroup[] {
    return remoteGroupSort.apply(remoteGroups.filter((group) => routedThrough(group.routes ?? [], controller)
      && matches(group.name, group.description)));
  }

  function controllerMembershipIDs(identity: ExternalIdentity, controller: RemoteController): Set<string> {
    const result = new Set<string>();
    for (const credentialID of controller.credential_ids) {
      for (const groupID of identity.group_ids_by_credential?.[credentialID] ?? []) result.add(groupID);
    }
    return result;
  }

  function remoteGroupMembers(group: ExternalGroup, controller: RemoteController): ExternalIdentity[] {
    const memberIDs = new Set<string>();
    for (const credentialID of controller.credential_ids) {
      for (const identityID of group.member_identity_ids_by_credential?.[credentialID] ?? []) memberIDs.add(identityID);
    }
    return controllerRemoteUsers(controller).filter((identity) => memberIDs.has(identity.id));
  }

  function remoteUserAccessLabel(identity: ExternalIdentity, controller: RemoteController): string {
    if (identity.global_access) return t("zones.filter.all");
    const memberships = controllerMembershipIDs(identity, controller);
    if (remoteGroups.some((group) => memberships.has(group.id) && Boolean(group.global_access))) return t("users.access.all_zones_via_group");
    const direct = Object.values(identity.zone_access ?? {}).filter(Boolean).length;
    const inheritedZones = new Set<string>();
    for (const group of remoteGroups) {
      if (!memberships.has(group.id)) continue;
      for (const [zoneID, access] of Object.entries(group.zone_access ?? {})) if (access) inheritedZones.add(zoneID);
    }
    const count = new Set([...Object.keys(identity.zone_access ?? {}).filter((id) => Boolean(identity.zone_access[id])), ...inheritedZones]).size;
    if (count > 0) return `${count} ${count === 1 ? t("terms.zone") : t("terms.zones")}${direct < count ? t("users.access.including_groups") : ""}`;
    return t("users.access.no_zones");
  }

  function remoteGroupAccessLabel(group: ExternalGroup): string {
    if (group.global_access) return t("zones.filter.all");
    const count = Object.values(group.zone_access ?? {}).filter(Boolean).length;
    return count > 0 ? `${count} ${count === 1 ? t("terms.zone") : t("terms.zones")}` : t("users.access.no_zones");
  }

  async function load() {
    loading = true;
    try {
      if (tab === "accounts") {
        const [userResult, credentials, identities, externalGroups] = await Promise.all([
          api.get<{ users: User[] }>("/api/v1/users"),
          federationApi.credentials(),
          federationApi.identities(),
          federationApi.groups(),
        ]);
        users = userResult.users ?? [];
        incomingCredentials = credentials;
        remoteUsers = identities;
        remoteGroups = externalGroups;
      } else if (tab === "groups") {
        const [groupResult, userResult, credentials, identities, externalGroups] = await Promise.all([
          api.get<{ groups: Group[] }>("/api/v1/groups"),
          api.get<{ users: User[] }>("/api/v1/users"),
          federationApi.credentials(),
          federationApi.identities(),
          federationApi.groups(),
        ]);
        groups = groupResult.groups ?? [];
        users = userResult.users ?? [];
        incomingCredentials = credentials;
        remoteUsers = identities;
        remoteGroups = externalGroups;
        if (ssoEnabled) {
          try {
            const directory = await api.get<Directory>("/api/v1/sso/directory");
            directoryEntries = directory.entries ?? [];
          } catch {
            directoryEntries = [];
          }
        }
      }
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void tab;
    void load();
  });

  async function createUser() {
    busy = true;
    try {
      await api.post("/api/v1/users", {
        username: username.trim(), display_name: displayName.trim(), email: email.trim(), password,
      });
      toasts.ok(t("users.message.created"));
      userModalOpen = false;
      username = "";
      displayName = "";
      email = "";
      password = "";
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("users.error.create_failed"));
    } finally {
      busy = false;
    }
  }


  function openEditUser(user: User) {
    editUserID = user.id;
    editUsername = user.username;
    editDisplayName = user.display_name;
    editEmail = user.email ?? "";
    editPassword = "";
    editTOTPEnabled = user.totp_enabled;
    editPasskeyCount = user.passkey_count ?? 0;
    editIsExternal = isExternal(user) && ssoEnabled;
    editUserOpen = true;
  }

  async function saveEditedUser() {
    // For a centrally managed account there is nothing to save here.
    if (editIsExternal) {
      editUserOpen = false;
      return;
    }
    busy = true;
    try {
      await api.patch(`/api/v1/users/${editUserID}`, {
        username: editUsername.trim(),
        display_name: editDisplayName.trim(),
        email: editEmail.trim(),
      });
      if (editPassword && !editIsSelf) {
        await withStepUp(() => api.post(`/api/v1/users/${editUserID}/password`, { password: editPassword }));
      }
      toasts.ok(editPassword ? t("users.message.saved_with_password") : t("users.message.saved"));
      editUserOpen = false;
      editPassword = "";
      await load();
      if (editUserID === auth.user?.id) await auth.load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("users.error.save_failed"));
    } finally {
      busy = false;
    }
  }

  async function resetEditedUserMFA() {
    if (!editTOTPEnabled) return;
    busy = true;
    try {
      await withStepUp(() => api.delete(`/api/v1/users/${editUserID}/mfa`));
      editTOTPEnabled = false;
      toasts.ok(t("users.mfa.reset_done"));
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("users.mfa.reset_failed"));
    } finally {
      busy = false;
    }
  }

  function requestDeleteUser(user: User) {
    if (user.id === auth.user?.id) return;
    deleteUserID = user.id;
    deleteUserLabel = user.display_name || user.username;
    deleteUserConfirmOpen = true;
  }

  async function deleteLocalUser() {
    if (!deleteUserID || deleteUserID === auth.user?.id) return;
    busy = true;
    try {
      await withStepUp(() => api.delete(`/api/v1/users/${deleteUserID}`));
      toasts.ok(t("users.message.deleted", { name: deleteUserLabel }));
      deleteUserConfirmOpen = false;
      if (editUserID === deleteUserID) editUserOpen = false;
      deleteUserID = "";
      deleteUserLabel = "";
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("users.error.delete_failed"));
    } finally {
      busy = false;
    }
  }

  async function createGroup() {
    if (!linksComplete(groupLinkRows)) return;
    busy = true;
    try {
      await api.post("/api/v1/groups", {
        name: groupName.trim(), description: groupDescription.trim(),
        external_links: linksFromRows(groupLinkRows),
      });
      toasts.ok(t("groups.message.created"));
      groupModalOpen = false;
      groupName = "";
      groupDescription = "";
      groupLinkRows = [];
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("groups.error.create_failed"));
    } finally {
      busy = false;
    }
  }



  async function openAccess(kind: "user" | "group", id: string, label: string) {
    accessKind = kind;
    accessID = id;
    accessLabel = label;
    accessProfile = null;
    accessSystemAdmin = false;
    accessGlobalZones = false;
    accessEffectiveSystemAdmin = false;
    accessEffectiveGlobalZones = false;
    accessZoneFilter = "";
    accessModalOpen = true;
    busy = true;
    try {
      const [profileResult, zoneResult] = await Promise.all([
        api.get<{ access: AccessProfile }>(`/api/v1/${kind === "user" ? "users" : "groups"}/${id}/access`),
        api.get<{ zones: AccessZone[]; remote_sources?: string[] }>("/api/v1/access/zones"),
      ]);
      accessProfile = profileResult.access;
      accessSystemAdmin = profileResult.access.system_admin;
      accessGlobalZones = profileResult.access.global_zone_access;
      accessEffectiveSystemAdmin = profileResult.access.effective_system_admin;
      accessEffectiveGlobalZones = profileResult.access.effective_global_zone_access;
      accessZones = zoneResult.zones ?? [];
      remoteSources = zoneResult.remote_sources ?? [];
      selectedZones = new Set(profileResult.access.zone_ids ?? []);
    } catch (error) {
      accessModalOpen = false;
      toasts.error(error instanceof Error ? error.message : t("users.access.load_failed"));
    } finally {
      busy = false;
    }
  }

  function toggleAccessZone(id: string) {
    const next = new Set(selectedZones);
    next.has(id) ? next.delete(id) : next.add(id);
    selectedZones = next;
  }

  async function saveAccess() {
    if (!accessProfile) return;
    busy = true;
    try {
      await api.put(`/api/v1/${accessKind === "user" ? "users" : "groups"}/${accessID}/access`, {
        system_admin: accessSystemAdmin,
        global_zone_access: accessGlobalZones,
        zone_ids: [...selectedZones],
      });
      toasts.ok(t("users.access.saved", { name: accessLabel }));
      accessModalOpen = false;
      await load();
      if (accessKind === "user" && accessID === auth.user?.id) await auth.load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("users.access.save_failed"));
    } finally {
      busy = false;
    }
  }

  async function openRemoteAccess(kind: "user" | "group", entity: ExternalIdentity | ExternalGroup) {
    remoteAccessKind = kind;
    remoteAccessID = entity.id;
    remoteAccessLabel = kind === "user"
      ? ((entity as ExternalIdentity).display_name || (entity as ExternalIdentity).username)
      : (entity as ExternalGroup).name;
    remoteAccessGlobal = Boolean(entity.global_access);
    remoteCurrentZoneAccess = { ...(entity.zone_access ?? {}) };
    remoteSelectedZones = new Set(Object.entries(entity.zone_access ?? {})
      .filter(([, access]) => Boolean(access))
      .map(([zoneID]) => zoneID));
    remoteAccessZoneFilter = "";
    remoteAccessModalOpen = true;
    busy = true;
    try {
      const zoneResult = await api.get<{ zones: AccessZone[] }>("/api/v1/access/zones");
      remoteAccessZones = zoneResult.zones ?? [];
    } catch (error) {
      remoteAccessModalOpen = false;
      toasts.error(error instanceof Error ? error.message : t("users.remote_access.load_failed"));
    } finally {
      busy = false;
    }
  }

  function toggleRemoteAccessZone(id: string) {
    const next = new Set(remoteSelectedZones);
    next.has(id) ? next.delete(id) : next.add(id);
    remoteSelectedZones = next;
  }

  async function saveRemoteAccess() {
    busy = true;
    try {
      if (remoteAccessKind === "user") {
        await federationApi.setGlobalAccess(remoteAccessID, remoteAccessGlobal ? "admin" : "");
      } else {
        await federationApi.setGroupGlobalAccess(remoteAccessID, remoteAccessGlobal ? "admin" : "");
      }
      for (const zone of remoteAccessZones) {
        const wanted = remoteSelectedZones.has(zone.id) ? "write" : "";
        const current = remoteCurrentZoneAccess[zone.id] ?? "";
        if (wanted === current) continue;
        if (remoteAccessKind === "user") {
          await federationApi.setZoneAccess(remoteAccessID, zone.id, wanted);
        } else {
          await federationApi.setGroupZoneAccess(remoteAccessID, zone.id, wanted);
        }
      }
      toasts.ok(t("users.remote_access.saved", { name: remoteAccessLabel }));
      remoteAccessModalOpen = false;
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("users.remote_access.save_failed"));
    } finally {
      busy = false;
    }
  }

  function userAccessLabel(user: User): string {
    if (user.effective_system_admin && user.effective_global_zone_access) return t("users.role.system_admin_all_zones");
    if (user.effective_system_admin) return t("users.role.system_admin_granted_zones");
    if (user.effective_global_zone_access) return t("zones.filter.all");
    return t("users.access.selected_zones");
  }

  function groupAccessLabel(group: Group): string {
    if (group.system_admin && group.global_zone_access) return t("users.role.system_admin_all_zones");
    if (group.system_admin) return t("users.role.system_admin_granted_zones");
    if (group.global_zone_access) return t("zones.filter.all");
    return t("users.access.selected_zones");
  }

  const tabs = [
    { id: "accounts", label: t("nav.users") },
    { id: "groups", label: t("users.field.groups") },
  ];
</script>

<PageHeader title={t("nav.users")} />

<div class="page-body">
  <Tabs {tabs} active={tab} onselect={(id) => router.go(`/users/${id}`)} />

  <SearchField bind:value={filter} placeholder={t("common.search.placeholder")} />

  <div class="list-primary-action">
    {#if tab === "accounts"}
      <button type="button" class="btn primary" onclick={() => (userModalOpen = true)}>{t("users.action.create")}</button>
    {:else if tab === "groups"}
      <button type="button" class="btn primary" onclick={() => (groupModalOpen = true)}>{t("groups.action.create")}</button>
    {/if}
  </div>

  {#if loading}
    <LoadingState what={t("common.field.entries")} rows={4} />

  {:else if tab === "accounts"}
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <SortHeader sort={userSort} key="account" label={t("users.field.account")} />
            <SortHeader sort={userSort} key="permissions" label={t("users.field.permissions")} />
            <SortHeader sort={userSort} key="status" label={t("common.field.status")} />
            <SortHeader sort={userSort} key="security" label={t("users.field.mfa_passkey")} />
            <SortHeader sort={userSort} key="login" label={t("users.field.last_sign_in")} />
            <th class="right"></th>
          </tr>
        </thead>
        <tbody>
          {#each visibleUsers as user (user.id)}
            <tr class="clickable" class:row-disabled={user.disabled} onclick={() => openEditUser(user)}>
              <td>
                <div class="cell-primary">{user.display_name || user.username}</div>
                <div class="cell-sub">{user.username}{user.email ? ` · ${user.email}` : ""}</div>
                {#if isExternal(user)}<div class="cell-sub">{providerName}</div>{/if}
              </td>
              <td>
                <div>{userAccessLabel(user)}</div>
                {#if user.effective_system_admin !== user.system_admin || user.effective_global_zone_access !== user.global_zone_access}
                  <div class="cell-sub">{t("users.access.includes_group_rights")}</div>
                {/if}
              </td>
              <td><StatusBadge label={user.disabled ? t("common.state.disabled") : t("common.state.active")} tone={user.disabled ? "warn" : "ok"} /></td>
              <td>
                <div class="security-statuses">
                  {#if user.access_lost_at}
                    <StatusBadge label={t("users.state.no_access")} tone="warn" plain />
                  {/if}
                  {#if isExternal(user) && ssoEnabled}
                    <StatusBadge label={t("users.state.central")} tone="neutral" plain />
                  {:else}
                    <StatusBadge label={user.totp_enabled ? t("users.mfa.active") : t("users.mfa.off")} tone={user.totp_enabled ? "ok" : "neutral"} plain />
                  {/if}
                  <StatusBadge label={user.passkey_count > 0 ? t("users.passkey.count", { count: user.passkey_count }) : t("users.passkey.none")} tone={user.passkey_count > 0 ? "ok" : "neutral"} plain />
                </div>
              </td>
              <td><TimeAgo value={user.last_login_at} /></td>
              <td class="right action-row" onclick={stopRowClick}>
                <button type="button" class="btn secondary small" onclick={() => openEditUser(user)}>{t("common.action.edit")}</button>
                <button
                  type="button"
                  class="btn secondary small"
                  disabled={user.id === auth.user?.id}
                  title={user.id === auth.user?.id ? t("users.access.own_not_editable") : t("users.access.edit")}
                  onclick={() => openAccess("user", user.id, user.display_name || user.username)}
                >{t("users.field.permissions")}</button>
                <button type="button" class="btn secondary small" onclick={async () => {
                  await api.patch(`/api/v1/users/${user.id}`, { disabled: !user.disabled });
                  await load();
                }}>{user.disabled ? t("common.action.activate") : t("common.action.disable")}</button>
                {#if user.id !== auth.user?.id}
                  <button type="button" class="btn danger small" onclick={() => requestDeleteUser(user)}>{t("common.action.delete")}</button>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>

    {#each remoteControllers as controller (controller.instance_uuid)}
      {@const controllerUsers = controllerRemoteUsers(controller)}
      <section class="remote-directory-section">
        <div class="section-head">
          <div>
            <h2>{t("users.remote.title", { controller: controller.name })}</h2>
            <p class="section-description">{t("users.remote.subtitle")}</p>
          </div>
        </div>
        {#if controllerUsers.length === 0}
          <div class="card remote-empty">{t("users.remote.empty")}</div>
        {:else}
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <SortHeader sort={remoteUserSort} key="name" label={t("nav.users")} />
                  <th>{t("users.access.on_this_instance")}</th>
                  <th>{t("users.field.groups")}</th>
                  <SortHeader sort={remoteUserSort} key="status" label={t("common.field.status")} />
                  <th class="right"></th>
                </tr>
              </thead>
              <tbody>
                {#each controllerUsers as identity (identity.id)}
                  <tr class="clickable" class:row-disabled={!identity.active} onclick={() => openRemoteAccess("user", identity)}>
                    <td>
                      <div class="cell-primary">{identity.display_name || identity.username}</div>
                      <div class="cell-sub">{identity.username}{identity.email ? ` · ${identity.email}` : ""}</div>
                      {#if identity.origin_instance_uuid !== controller.instance_uuid}
                        <div class="cell-sub">{t("users.remote.forwarded_origin")} <span class="mono">{identity.origin_instance_uuid}</span></div>
                      {/if}
                    </td>
                    <td>{remoteUserAccessLabel(identity, controller)}</td>
                    <td>{controllerMembershipIDs(identity, controller).size}</td>
                    <td><StatusBadge label={identity.active ? t("common.state.active") : t("common.state.inactive")} tone={identity.active ? "ok" : "warn"} /></td>
                    <td class="right" onclick={stopRowClick}><button type="button" class="btn secondary small" onclick={() => openRemoteAccess("user", identity)}>{t("users.field.permissions")}</button></td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </section>
    {/each}

  {:else if tab === "groups"}
    {#if groups.length === 0}
      <EmptyState title={t("groups.empty")} description={t("groups.empty_hint")} />
    {:else}
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <SortHeader sort={groupSort} key="name" label={t("users.field.group")} />
              <SortHeader sort={groupSort} key="permissions" label={t("users.field.permissions")} />
              <SortHeader sort={groupSort} key="members" label={t("users.field.members")} />
              <th class="right"></th>
            </tr>
          </thead>
          <tbody>
            {#each visibleGroups as group (group.id)}
              <tr class="clickable" onclick={() => openAccess("group", group.id, group.name)}>
                <td class="group-name-cell">
                  <div class="cell-primary">{group.name}</div>
                  {#if group.description}<div class="cell-sub">{group.description}</div>{/if}
                  {#each group.external_links ?? [] as link (link.kind + link.value)}
                    <div class="cell-sub group-external" title={`${providerName}: ${link.value}`}>
                      <span class="group-external-kind">{kindLabel(link.kind)}</span>
                      <span class="group-external-value">
                        <span class="mono">{link.value}</span>{link.include_children ? t("users.links.with_subgroups") : ""}
                        {#if link.missing}<span class="badge warn">{t("sso.state.gone")}</span>{/if}
                      </span>
                    </div>
                  {/each}
                </td>
                <td>{groupAccessLabel(group)}</td>
                <td class="group-members-cell" onclick={stopRowClick}>
                  <select class="group-member-select" value="" onchange={async (event) => {
                    const userId = event.currentTarget.value;
                    if (!userId) return;
                    await api.post(`/api/v1/groups/${group.id}/members`, { user_id: userId });
                    toasts.ok(t("groups.member.added"));
                    event.currentTarget.value = "";
                    await load();
                  }}>
                    <option value="">{t("groups.member.count_add", { count: group.member_ids.length })}</option>
                    {#each users.filter((u) => !group.member_ids.includes(u.id) && !(followsProvider(group) && isExternal(u))) as user (user.id)}
                      <option value={user.id}>{user.display_name || user.username}</option>
                    {/each}
                  </select>

                  {#if group.member_ids.length > 0}
                    <div class="cell-sub member-list">
                      {#each group.member_ids as memberId (memberId)}
                        {@const member = users.find((u) => u.id === memberId)}
                        {#if followsProvider(group) && isExternal(member)}
                          <span class="member-managed" title={t("groups.member.from_provider", { provider: providerName })}>{member?.username ?? memberId}</span>
                        {:else}
                        <button type="button" class="linkish" title={t("groups.member.remove")} onclick={async () => {
                          try {
                            await api.delete(`/api/v1/groups/${group.id}/members/${memberId}`);
                            toasts.ok(t("groups.member.removed"));
                            await load();
                          } catch (error) {
                            toasts.error(error instanceof Error ? error.message : t("groups.member.remove_failed"));
                          }
                        }}>{member?.username ?? memberId} ×</button>
                        {/if}
                      {/each}
                    </div>
                  {/if}
                </td>
                <td class="right action-row" onclick={stopRowClick}>
                  {#if ssoEnabled || followsProvider(group)}
                    <button type="button" class="btn secondary small" onclick={() => openLink(group)}>{t("groups.field.assignment")}</button>
                  {/if}
                  <button type="button" class="btn secondary small" onclick={() => openAccess("group", group.id, group.name)}>{t("users.field.permissions")}</button>
                  <button type="button" class="btn danger small" onclick={async () => {
                    try {
                      await api.delete(`/api/v1/groups/${group.id}`);
                      toasts.ok(t("groups.message.deleted"));
                      await load();
                    } catch (error) {
                      toasts.error(error instanceof Error ? error.message : t("groups.error.delete_failed"));
                    }
                  }}>{t("common.action.delete")}</button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}

    {#each remoteControllers as controller (controller.instance_uuid)}
      {@const controllerGroups = controllerRemoteGroups(controller)}
      <section class="remote-directory-section">
        <div class="section-head">
          <div>
            <h2>{t("groups.remote.title", { controller: controller.name })}</h2>
            <p class="section-description">{t("groups.remote.subtitle")}</p>
          </div>
        </div>
        {#if controllerGroups.length === 0}
          <div class="card remote-empty">{t("groups.remote.empty")}</div>
        {:else}
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <SortHeader sort={remoteGroupSort} key="name" label={t("users.field.group")} />
                  <SortHeader sort={remoteGroupSort} key="access" label={t("users.access.on_this_instance")} />
                  <th>{t("users.field.members")}</th>
                  <SortHeader sort={remoteGroupSort} key="status" label={t("common.field.status")} />
                  <th class="right"></th>
                </tr>
              </thead>
              <tbody>
                {#each controllerGroups as group (group.id)}
                  {@const members = remoteGroupMembers(group, controller)}
                  <tr class="clickable" class:row-disabled={!group.active} onclick={() => openRemoteAccess("group", group)}>
                    <td>
                      <div class="cell-primary">{group.name}</div>
                      {#if group.description}<div class="cell-sub">{group.description}</div>{/if}
                      {#if group.origin_instance_uuid !== controller.instance_uuid}
                        <div class="cell-sub">{t("users.remote.forwarded_origin")} <span class="mono">{group.origin_instance_uuid}</span></div>
                      {/if}
                    </td>
                    <td>{remoteGroupAccessLabel(group)}</td>
                    <td>
                      <div>{members.length} {members.length === 1 ? t("groups.field.member") : t("users.field.members")}</div>
                      {#if members.length > 0}
                        <div class="cell-sub">{members.map((member) => member.display_name || member.username).join(", ")}</div>
                      {/if}
                    </td>
                    <td><StatusBadge label={group.active ? t("common.state.active") : t("common.state.inactive")} tone={group.active ? "ok" : "warn"} /></td>
                    <td class="right" onclick={stopRowClick}><button type="button" class="btn secondary small" onclick={() => openRemoteAccess("group", group)}>{t("users.field.permissions")}</button></td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </section>
    {/each}

  {/if}
</div>

<Modal bind:open={userModalOpen} title={t("users.action.create")} confirmLabel={t("common.action.create")} {busy} onconfirm={createUser} oncancel={() => (userModalOpen = false)}>
  <Field label={t("users.field.username")}><input type="text" bind:value={username} autocomplete="username" /></Field>
  <Field label={t("users.field.display_name")} optional><input type="text" bind:value={displayName} /></Field>
  <Field label={t("users.field.email_address")} optional><input type="email" bind:value={email} autocomplete="email" /></Field>
  <Field label={t("users.field.initial_password")} hint={t("account.password.min_length")}><input type="password" bind:value={password} autocomplete="new-password" /></Field>
  <p class="section-hint">{t("users.create.hint")}</p>
</Modal>


<Modal bind:open={editUserOpen} title={t("users.edit.title", { name: editUsername })} confirmLabel={editIsExternal ? t("common.action.close") : t("common.action.save")} {busy} wide onconfirm={saveEditedUser} oncancel={() => (editUserOpen = false)}>
  {#if editIsExternal}
    <div class="message info">{t("users.edit.managed_by_provider", { provider: providerName })}</div>
  {/if}
  <div class="edit-user-grid">
    <Field label={t("users.field.username")}><input type="text" bind:value={editUsername} autocomplete="username" disabled={editIsExternal} /></Field>
    <Field label={t("users.field.display_name")}><input type="text" bind:value={editDisplayName} disabled={editIsExternal} /></Field>
    <Field label={t("users.field.email_address")} optional><input type="email" bind:value={editEmail} autocomplete="email" disabled={editIsExternal} /></Field>
    {#if editIsExternal}
      <div class="edit-external-actions">
        <button type="button" class="btn secondary" disabled={busy || editIsSelf} onclick={() => (unlinkConfirmOpen = true)}>{t("users.unlink.action")}</button>
      </div>
    {:else if !editIsSelf}
      <Field label={t("account.password.new")} optional hint={t("users.edit.password_hint")}>
        <input type="password" bind:value={editPassword} autocomplete="new-password" />
      </Field>
    {:else}
      <div class="message info edit-self-note">{t("users.edit.own_password_hint")}</div>
    {/if}
  </div>

  <div class="account-security-card">
    <div>
      <strong>{t("users.security.title")}</strong>
      <div class="cell-sub">{t("users.security.mfa_explanation")}</div>
    </div>
    <div class="security-statuses">
      <StatusBadge label={editTOTPEnabled ? t("users.mfa.configured") : t("users.mfa.not_configured")} tone={editTOTPEnabled ? "ok" : "neutral"} />
      <StatusBadge label={editPasskeyCount > 0 ? t("users.passkey.count", { count: editPasskeyCount }) : t("users.passkey.none")} tone={editPasskeyCount > 0 ? "ok" : "neutral"} />
    </div>
    <div class="security-actions">
      {#if !editIsSelf}
        <button type="button" class="btn secondary" disabled={!editTOTPEnabled || busy} onclick={() => (mfaResetConfirmOpen = true)}>{t("users.mfa.reset")}</button>
        {#if editTOTPEnabled}
          <span class="hint">{t("users.mfa.reset_hint")}</span>
        {/if}
      {:else}
        <span class="hint">{t("users.mfa.own_hint")}</span>
      {/if}
    </div>
  </div>
</Modal>

<ConfirmDialog
  bind:open={mfaResetConfirmOpen}
  title={t("users.mfa.reset")}
  danger
  {busy}
  confirmLabel={t("users.mfa.reset")}
  facts={[
    [t("common.state.will_be_removed"), t("users.mfa.reset_removes_totp")],
    [t("common.state.kept"), editPasskeyCount > 0 ? t("users.passkey.stored_count", { count: editPasskeyCount }) : t("users.mfa.reset_keeps_passkeys")],
    [t("users.field.sessions"), t("users.mfa.reset_ends_sessions")],
  ]}
  warning={t("users.mfa.reset_reconfigure")}
  onconfirm={() => { mfaResetConfirmOpen = false; void resetEditedUserMFA(); }}
  oncancel={() => (mfaResetConfirmOpen = false)}
/>

<ConfirmDialog
  bind:open={deleteUserConfirmOpen}
  title={t("users.delete.title", { name: deleteUserLabel })}
  danger
  {busy}
  confirmLabel={t("users.delete.confirm")}
  facts={[
    [t("users.field.account"), deleteUserLabel],
    [t("common.state.will_be_removed"), t("users.delete.removes")],
    [t("common.state.kept"), t("users.delete.keeps_history")],
  ]}
  warning={t("users.delete.warning")}
  onconfirm={() => { void deleteLocalUser(); }}
  oncancel={() => {
    deleteUserConfirmOpen = false;
    deleteUserID = "";
    deleteUserLabel = "";
  }}
/>

<Modal bind:open={groupModalOpen} title={t("groups.action.create")} confirmLabel={t("common.action.create")} {busy} onconfirm={createGroup} oncancel={() => (groupModalOpen = false)}>
  <Field label={t("common.field.name")}><input type="text" bind:value={groupName} maxlength="64" /></Field>
  <Field label={t("common.field.description")} optional><input type="text" bind:value={groupDescription} maxlength="160" /></Field>
  {#if ssoEnabled}
    <Field label={t("groups.links.title", { provider: providerName })} optional hint={t("groups.links.hint")}>
      <ExternalLinksEditor bind:rows={groupLinkRows} entries={directoryEntries} disabled={busy} />
    </Field>
  {/if}
  <p class="section-hint">{t("groups.create.hint")}</p>
</Modal>

<Modal bind:open={linkModalOpen} title={t("groups.links.dialog_title", { name: linkGroupName })} confirmLabel={t("common.action.save")} {busy} onconfirm={saveLink} oncancel={() => (linkModalOpen = false)}>
  <Field label={t("groups.links.label", { provider: providerName })} hint={t("groups.links.any_match")}>
    <ExternalLinksEditor bind:rows={linkRows} entries={directoryEntries} disabled={busy} />
  </Field>
</Modal>

<ConfirmDialog
  bind:open={unlinkConfirmOpen}
  title={t("users.unlink.title", { name: editUsername })}
  danger
  {busy}
  confirmLabel={t("users.unlink.action")}
  facts={[
    [t("users.field.account"), t("users.unlink.fact_account")],
    [t("common.state.will_be_removed"), t("users.unlink.memberships_from", { provider: providerName })],
    [t("common.state.kept"), t("users.unlink.fact_kept")],
    [t("users.field.sessions"), t("users.mfa.reset_ends_sessions")],
  ]}
  warning={t("users.unlink.relink_hint")}
  onconfirm={() => { void unlinkEditedUser(); }}
  oncancel={() => (unlinkConfirmOpen = false)}
/>

<Modal bind:open={accessModalOpen} title={t("users.access.title", { name: accessLabel })} confirmLabel={t("common.action.save")} {busy} wide onconfirm={saveAccess} oncancel={() => (accessModalOpen = false)}>
  {#if accessProfile}
    <div class="access-options">
      {#if accessRightsManaged}
        <div class="message info small">{t("users.access.managed_by_provider", { provider: providerName })}</div>
      {/if}
      <label class="access-option">
        <input type="checkbox" bind:checked={accessSystemAdmin} disabled={accessRightsManaged} />
        <span><strong>{t("users.role.system_admin")}</strong><small>{t("users.access.system_admin_hint")}</small></span>
      </label>
      {#if accessKind === "user" && accessEffectiveSystemAdmin && !accessSystemAdmin}
        <div class="message info small">{t("users.access.system_admin_via_group")}</div>
      {/if}

      <label class="access-option">
        <input type="checkbox" bind:checked={accessGlobalZones} disabled={accessRightsManaged} />
        <span><strong>{t("zones.filter.all")}</strong><small>{t("users.access.all_zones_hint")}</small></span>
      </label>
      {#if accessKind === "user" && accessEffectiveGlobalZones && !accessGlobalZones}
        <div class="message info small">{t("users.access.all_zones_via_group_hint")}</div>
      {/if}
    </div>

    <div class="access-zone-section">
      <div class="section-head access-zone-head">
        <div>
          <strong>{t("users.access.selected_zones")}</strong>
          <div class="cell-sub">{t("users.access.direct_hint")}</div>
        </div>
        <span class="muted small">{t("users.access.selected_count", { count: selectedZones.size })}</span>
      </div>
      <SearchField bind:value={accessZoneFilter} placeholder={t("zones.search.placeholder")} />
      <div class:scope-muted={accessGlobalZones} class="zone-picker">
        {#if visibleAccessZones.length === 0}
          <p class="muted small">{t("users.access.no_matching_zone")}</p>
        {:else}
          {#each visibleAccessZones as zone (zone.id)}
            <label class="zone-choice">
              <input type="checkbox" checked={selectedZones.has(zone.id)} onchange={() => toggleAccessZone(zone.id)} />
              <span>
                <strong>{zone.name}</strong>
                {#if zone.source}<small>{zone.source}</small>{/if}
              </span>
            </label>
          {/each}
        {/if}
      </div>
      {#if accessGlobalZones}
        <p class="hint">{t("users.access.selection_overridden")}</p>
      {/if}
      {#if remoteSources.length > 0}
        <div class="message info remote-rights-note">
          <strong>{t("users.access.remote_not_here")}</strong>
          <span>{t("users.access.remote_where", { sources: remoteSources.join(", ") })}</span>
        </div>
      {/if}
    </div>
  {:else}
    <LoadingState what={t("users.field.permissions")} rows={4} />
  {/if}
</Modal>

<Modal bind:open={remoteAccessModalOpen} title={t("users.remote_access.title", { name: remoteAccessLabel })} confirmLabel={t("common.action.save")} {busy} wide onconfirm={saveRemoteAccess} oncancel={() => (remoteAccessModalOpen = false)}>
  <div class="access-options">
    <label class="access-option">
      <input type="checkbox" bind:checked={remoteAccessGlobal} />
      <span>
        <strong>{t("zones.filter.all")}</strong>
        <small>{t("users.remote_access.all_zones_hint")}</small>
      </span>
    </label>
  </div>

  <div class="access-zone-section">
    <div class="section-head access-zone-head">
      <div>
        <strong>{t("users.access.selected_zones")}</strong>
        <div class="cell-sub">{t("users.remote_access.zone_hint")}</div>
      </div>
      <span class="muted small">{t("users.access.selected_count", { count: remoteSelectedZones.size })}</span>
    </div>
    <SearchField bind:value={remoteAccessZoneFilter} placeholder={t("users.access.search_local")} />
    <div class:scope-muted={remoteAccessGlobal} class="zone-picker">
      {#if visibleRemoteAccessZones.length === 0}
        <p class="muted small">{t("users.access.no_matching_local")}</p>
      {:else}
        {#each visibleRemoteAccessZones as zone (zone.id)}
          <label class="zone-choice">
            <input type="checkbox" checked={remoteSelectedZones.has(zone.id)} onchange={() => toggleRemoteAccessZone(zone.id)} />
            <span><strong>{zone.name}</strong></span>
          </label>
        {/each}
      {/if}
    </div>
    {#if remoteAccessGlobal}
      <p class="hint">{t("users.access.single_overridden")}</p>
    {/if}
  </div>
</Modal>



<style>
  .action-row { display: flex; justify-content: flex-end; gap: .35rem; white-space: nowrap; }
  .security-statuses { display: flex; flex-wrap: wrap; gap: .35rem; align-items: center; }
  .edit-user-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .85rem; }
  .account-security-card { margin-top: 1rem; padding: .9rem; border: 1px solid var(--border); border-radius: .6rem; display: grid; gap: .75rem; background: var(--surface-sunken); }
  .security-actions { display: flex; align-items: center; gap: .7rem; flex-wrap: wrap; }
  .edit-self-note { align-self: end; margin: 0; }
  .edit-external-actions { align-self: end; }
  /* Kind and value side by side: when a long path wraps, the kind stays at
     its beginning. */
  .group-name-cell { min-width: 14rem; }
  .group-external { display: grid; grid-template-columns: 5.3rem minmax(0, 1fr); gap: .4rem; align-items: baseline; }
  .group-external-kind { font-size: 11px; font-weight: 600; letter-spacing: .03em; text-transform: uppercase; color: var(--text-muted); }
  .group-external-value { overflow-wrap: anywhere; }
  .group-external .badge { margin-left: .35rem; }
  .member-managed { font-size: 12px; color: var(--text-muted); }
  @media (max-width: 720px) { .edit-user-grid { grid-template-columns: 1fr; } }
  .member-list { margin-top: .35rem; display: flex; gap: .45rem; flex-wrap: wrap; }
  .access-options { display: grid; gap: .65rem; }
  .access-option {
    display: flex;
    align-items: flex-start;
    gap: .7rem;
    padding: .75rem;
    border: 1px solid var(--border);
    border-radius: .55rem;
    background: var(--surface-sunken);
    cursor: pointer;
  }
  .access-option input { margin-top: .2rem; }
  .access-option span { display: grid; gap: .2rem; }
  .access-option small { color: var(--muted); }
  .access-zone-section { margin-top: 1rem; }
  .access-zone-head { align-items: end; }
  .zone-picker {
    display: grid;
    gap: 0;
    margin-top: .65rem;
    max-height: 22rem;
    overflow: auto;
    border: 1px solid var(--border);
    border-radius: .55rem;
    background: var(--surface);
  }
  .zone-choice {
    display: flex;
    align-items: center;
    gap: .65rem;
    min-height: 2.45rem;
    padding: .42rem .7rem;
    border-bottom: 1px solid var(--border);
    cursor: pointer;
  }
  .zone-choice:last-child { border-bottom: 0; }
  .zone-choice:hover { color: var(--accent); }
  .zone-choice input { margin: 0; }
  .zone-choice span { display: flex; align-items: baseline; gap: .55rem; min-width: 0; }
  .zone-choice strong { font-weight: 600; }
  .zone-choice small { color: var(--muted); }
  .scope-muted { opacity: .68; }
  .remote-directory-section { margin-top: 2rem; display: grid; gap: .7rem; }
  .remote-empty { color: var(--muted); }
  .remote-rights-note { margin-top: 1rem; display: grid; gap: .25rem; }
</style>
