<script lang="ts">
  import { t } from "$lib/i18n";
  import { api, ApiError, withStepUp } from "$lib/api/client";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import { auth } from "$lib/auth/auth.store.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import ConfirmDialog from "$lib/components/ConfirmDialog.svelte";
  import TimeAgo from "$lib/components/TimeAgo.svelte";
  import { SSO_TEST } from "$features/auth/sso";
  import type { Directory, DirectoryKindStatus } from "$features/users/external-links";

  import ProviderSetupPanel from "./ProviderSetupPanel.svelte";
  import Assignments from "./Assignments.svelte";
  import LoginTestDialog from "./LoginTestDialog.svelte";
  import OrphansDialog from "./OrphansDialog.svelte";
  import ProvisionDialog from "./ProvisionDialog.svelte";
  import {
    PROVIDERS, kindPluralName, statusLabel, statusTone, switchProfile,
    type CheckResult, type LoginTestResult, type ProviderType, type SsoConfig,
  } from "./sso-admin";

  // What the form saves. The "active" state is not part of it: saving is not
  // activating.
  const FIELDS = [
    "provider", "provider_name", "button_label", "issuer", "server_url", "realm", "tenant",
    "client_id", "secret_expires_on", "behavior", "provider_logout",
    "auto_create", "link_policy", "orphan_auto_delete", "orphan_days",
    "directory_enabled", "directory_sync_minutes",
    "scopes", "groups_claim", "groups_base", "roles_claim", "client_roles_claim",
    "username_claim", "name_claim", "email_claim", "membership_sources",
    "clock_skew_seconds", "max_session_hours", "recheck_minutes",
    "local_login_linked", "keep_manual_rights",
  ] as const;

  let config = $state<SsoConfig | null>(null);
  // The saved state: for "unsaved changes" and for everything that only
  // applies while it was already set that way before editing.
  let stored = $state<SsoConfig | null>(null);
  let loading = $state(true);
  let busy = $state("");

  let secret = $state("");
  let replacingSecret = $state(false);
  let expiryEnabled = $state(false);
  let advancedOpen = $state(false);

  let check = $state<CheckResult | null>(null);
  let notice = $state("");
  let directory = $state<Directory | null>(null);

  let failedCheckOpen = $state(false);
  let newAddressesOpen = $state(false);
  let loginTestOpen = $state(false);
  let loginTest = $state<LoginTestResult | null>(null);
  let loginTestWaiting = $state(false);
  let orphansOpen = $state(false);
  let provisionOpen = $state(false);
  let assignmentsVersion = $state(0);

  let active = $derived(stored !== null && stored.mode !== "disabled");
  let managed = $derived(new Set(config?.managed ?? []));
  let displayName = $derived(config?.provider_name.trim() || config?.default_name || "");
  let dirty = $derived.by(() => {
    if (!config || !stored) return false;
    if (secret !== "") return true;
    const a = config as unknown as Record<string, unknown>;
    const b = stored as unknown as Record<string, unknown>;
    return FIELDS.some((field) => String(a[field] ?? "") !== String(b[field] ?? ""));
  });
  let directoryActive = $derived(Boolean(stored?.directory_enabled && stored.directory_supported));
  let linksByEmail = $derived(config?.link_policy === "email" || config?.link_policy === "username_or_email");
  let linksByUsername = $derived(config?.link_policy === "username" || config?.link_policy === "username_or_email");

  function accept(next: SsoConfig) {
    config = { ...next };
    stored = next;
    secret = "";
    replacingSecret = false;
    expiryEnabled = next.secret_expires_on !== "";
    if (next.check) check = next.check;
  }

  async function load() {
    loading = true;
    try {
      const result = await api.get<{ config: SsoConfig }>("/api/v1/sso/config");
      accept(result.config);
      void loadDirectory(false);
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("sso.error.load_failed"));
    } finally {
      loading = false;
    }
  }

  $effect(() => { void load(); });

  async function loadDirectory(refresh: boolean) {
    if (!stored?.directory_enabled || !stored.directory_supported) {
      directory = null;
      return;
    }
    try {
      directory = await api.get<Directory>(`/api/v1/sso/directory${refresh ? "?refresh=1" : ""}`);
    } catch {
      directory = null;
    }
  }

  function setLinkPolicy(email: boolean, username: boolean) {
    if (!config) return;
    config.link_policy = email && username ? "username_or_email" : email ? "email" : username ? "username" : "none";
  }

  function payload(): Record<string, unknown> {
    if (!config) return {};
    const body: Record<string, unknown> = {
      provider: config.provider,
      provider_name: config.provider_name,
      button_label: config.button_label,
      client_id: config.client_id,
      secret_expires_on: expiryEnabled ? config.secret_expires_on : "",
      behavior: config.behavior,
      provider_logout: config.provider_logout,
      auto_create: config.auto_create,
      link_policy: config.link_policy,
      orphan_auto_delete: config.orphan_auto_delete,
      orphan_days: Number(config.orphan_days) || 30,
      directory_enabled: config.directory_enabled && config.provider !== "generic",
      directory_sync_minutes: Number(config.directory_sync_minutes) || 0,
      scopes: config.scopes,
      groups_claim: config.groups_claim,
      groups_base: config.groups_base,
      roles_claim: config.roles_claim,
      client_roles_claim: config.client_roles_claim,
      username_claim: config.username_claim,
      name_claim: config.name_claim,
      email_claim: config.email_claim,
      membership_sources: config.membership_sources,
      clock_skew_seconds: Number(config.clock_skew_seconds) || 0,
      max_session_hours: Number(config.max_session_hours) || 12,
      recheck_minutes: Number(config.recheck_minutes) || 0,
      local_login_linked: config.local_login_linked,
      keep_manual_rights: config.keep_manual_rights,
    };
    if (config.provider === "keycloak") {
      body.server_url = config.server_url;
      body.realm = config.realm;
    } else if (config.provider === "entra") {
      body.tenant = config.tenant;
    } else {
      body.issuer = config.issuer;
    }
    // The secret is sent only when it is replaced.
    if (secret !== "") body.client_secret = secret;
    return body;
  }

  function fail(error: unknown, fallback: string) {
    toasts.error(error instanceof Error ? error.message : fallback);
  }

  /** Saves. Returns false if that did not succeed. */
  async function persist(quiet = false): Promise<boolean> {
    if (!config) return false;
    try {
      const result = await withStepUp(() => api.put<{
        config: SsoConfig; check?: CheckResult; check_failed?: boolean;
      }>("/api/v1/sso/config", payload()));
      accept(result.config);
      if (result.check) check = result.check;
      void auth.refreshInstance();
      void loadDirectory(true);
      if (result.check_failed) failedCheckOpen = true;
      else if (!quiet) toasts.ok(t("common.message.saved"));
      return true;
    } catch (error) {
      fail(error, t("settings.error.save_failed"));
      return false;
    }
  }

  async function run(name: string, action: () => Promise<void>) {
    if (busy) return;
    busy = name;
    notice = "";
    try {
      await action();
    } finally {
      busy = "";
    }
  }

  const save = () => run("save", async () => { await persist(); });

  const runCheck = () => run("check", async () => {
    if (dirty && !(await persist(true))) return;
    try {
      const result = await api.post<{ check: CheckResult; config: SsoConfig }>("/api/v1/sso/check", {});
      accept(result.config);
      check = result.check;
      void loadDirectory(false);
    } catch (error) {
      fail(error, t("sso.check.failed"));
    }
  });

  async function setActive(next: boolean) {
    try {
      const result = await withStepUp(() =>
        api.post<{ config: SsoConfig }>("/api/v1/sso/active", { active: next }));
      accept(result.config);
      void auth.refreshInstance();
      toasts.ok(next ? t("sso.message.activated") : t("sso.message.deactivated"));
    } catch (error) {
      // Not activated: the response says why.
      if (error instanceof ApiError && error.code === "sso_not_activated") {
        const body = error.payload as { config?: SsoConfig; check?: CheckResult } | null;
        if (body?.config) accept(body.config);
        if (body?.check) check = body.check;
        notice = error.message;
        return;
      }
      fail(error, t("sso.error.toggle_failed"));
    }
  }

  const toggleActive = () => run("active", async () => {
    const next = !active;
    if (next && dirty && !(await persist(true))) return;
    await setActive(next);
  });

  const startLoginTest = () => run("login-test", async () => {
    if (dirty && !(await persist(true))) return;
    loginTest = null;
    loginTestWaiting = true;
    const opened = window.open(SSO_TEST, "zoneforge-login-test", "popup,width=520,height=720");
    if (!opened) {
      loginTestWaiting = false;
      toasts.error(t("sso.error.window_blocked"));
      return;
    }
    // The two windows are separate; the result is polled.
    for (let attempt = 0; attempt < 400 && loginTestWaiting; attempt++) {
      await new Promise((resolve) => window.setTimeout(resolve, 1500));
      try {
        const result = await api.get<{ result: LoginTestResult | null }>("/api/v1/sso/login-test");
        if (result.result) {
          loginTest = result.result;
          break;
        }
      } catch { /* keep asking */ }
      if (opened.closed && attempt > 2) {
        // Closed without a result: one last poll follows.
        const last = await api.get<{ result: LoginTestResult | null }>("/api/v1/sso/login-test").catch(() => null);
        loginTest = last?.result ?? null;
        break;
      }
    }
    loginTestWaiting = false;
    if (loginTest) {
      loginTestOpen = true;
      const fresh = await api.get<{ config: SsoConfig }>("/api/v1/sso/config").catch(() => null);
      if (fresh && !dirty) accept(fresh.config);
    }
  });

  const syncDirectory = () => run("sync", async () => {
    try {
      const result = await api.post<{ result: { lost: number; restored: number; removed: number } }>("/api/v1/sso/sync", {});
      await loadDirectory(false);
      assignmentsVersion += 1;
      const parts = [];
      if (result.result.lost) parts.push(t("sso.sync.lost", { count: result.result.lost }));
      if (result.result.restored) parts.push(t("sso.sync.restored", { count: result.result.restored }));
      if (result.result.removed) parts.push(t("sso.message.orphans_deleted", { count: result.result.removed }));
      toasts.ok(parts.length ? t("sso.directory.synced_with", { parts: parts.join(", ") }) : t("sso.directory.synced"));
    } catch (error) {
      fail(error, t("sso.directory.sync_failed"));
    }
  });

  const useNewAddresses = () => run("addresses", async () => {
    try {
      const result = await withStepUp(() =>
        api.put<{ config: SsoConfig }>("/api/v1/sso/config", { legacy_paths: false }));
      const edited = config;
      accept(result.config);
      // What is being edited stays.
      if (edited && config) config = { ...edited, legacy_paths: false, addresses: result.config.addresses };
      newAddressesOpen = false;
      toasts.ok(t("sso.message.new_addresses_active"));
    } catch (error) {
      fail(error, t("sso.error.switch_failed"));
    }
  });

  /** "All signed-in users" belongs to the permissions and is saved on its own. */
  async function setAccessPolicy(value: string): Promise<boolean> {
    try {
      const result = await withStepUp(() =>
        api.put<{ config: SsoConfig }>("/api/v1/sso/config", { access_policy: value }));
      if (stored) stored = { ...stored, access_policy: result.config.access_policy };
      if (config) config.access_policy = result.config.access_policy;
      return true;
    } catch (error) {
      fail(error, t("sso.error.setting_failed"));
      return false;
    }
  }

  function kindSummary(label: string, status: DirectoryKindStatus): string {
    return status.read ? `${status.count} ${label}` : `${label}: ${status.error || t("sso.directory.not_read")}`;
  }

  async function copy(value: string) {
    try {
      await navigator.clipboard.writeText(value);
      toasts.ok(t("common.message.copied"));
    } catch {
      toasts.error(t("common.error.copy_failed"));
    }
  }
</script>

{#if loading}
  <LoadingState what={t("nav.sign_in")} rows={5} />
{:else if config && stored}
  <section class="section">
    <div class="card sso-card">
      <!-- 1. Status and switch -->
      <div class="sso-status">
        <span class="badge {statusTone(stored.status)}" data-testid="sso-status">{statusLabel(stored.status)}</span>
        <label class="checkbox sso-switch">
          <input type="checkbox" checked={active} disabled={busy !== ""} onchange={(event) => {
            event.currentTarget.checked = active;
            void toggleActive();
          }} data-testid="sso-active" />
          <span>{t("sso.field.active")}</span>
        </label>
      </div>

      {#if notice}
        <p class="message warn" data-testid="sso-notice">{notice}</p>
      {/if}
      {#if !stored.public_url}
        <p class="message warn">{t("sso.warning.no_public_url")}</p>
      {/if}
      {#if active && !stored.local_administrator_available}
        <p class="message warn">{t("sso.warning.no_local_admin")}</p>
      {/if}
      {#if stored.secret_expiry_warning}
        <p class="message warn">{t("sso.warning.secret_expires", { date: stored.secret_expiry_warning })}</p>
      {/if}

      <div class="sso-grid">
        <!-- 2. Provider, 3. Display name -->
        <label>
          <span>{t("sso.field.provider")}</span>
          <select value={config.provider} onchange={(event) => config && switchProfile(config, event.currentTarget.value as ProviderType)} disabled={managed.has("issuer")} data-testid="sso-provider">
            {#each PROVIDERS as provider (provider.id)}
              <option value={provider.id}>{provider.label}</option>
            {/each}
          </select>
        </label>
        <label>
          <span>{t("users.field.display_name")}</span>
          <input type="text" bind:value={config.provider_name} placeholder={config.default_name} maxlength="80" />
        </label>

        <!-- 4. Connection per profile -->
        {#if managed.has("issuer")}
          <label class="sso-wide">
            <span>{t("sso.field.issuer")}</span>
            <input type="text" value={config.issuer} readonly />
            <span class="sso-given">{t("common.state.set_by_environment")}</span>
          </label>
        {:else if config.provider === "keycloak"}
          <label>
            <span>{t("sso.field.server_url")}</span>
            <input type="url" bind:value={config.server_url} placeholder={t("example.identity_url")} autocomplete="off" data-testid="sso-server" />
          </label>
          <label>
            <span>{t("sso.field.realm")}</span>
            <input type="text" bind:value={config.realm} autocomplete="off" data-testid="sso-realm" />
          </label>
          <label class="sso-wide">
            <span>{t("sso.field.issuer")}</span>
            <input type="text" value={config.server_url && config.realm ? `${config.server_url.replace(/\/+$/, "")}/realms/${config.realm}` : ""} readonly tabindex="-1" />
          </label>
        {:else if config.provider === "entra"}
          <label>
            <span>{t("sso.field.tenant")}</span>
            <input type="text" bind:value={config.tenant} autocomplete="off" />
          </label>
          <label>
            <span>{t("sso.field.issuer")}</span>
            <input type="text" value={config.tenant ? `https://login.microsoftonline.com/${config.tenant}/v2.0` : ""} readonly tabindex="-1" />
          </label>
        {:else}
          <label class="sso-wide">
            <span>{t("sso.field.issuer_url")}</span>
            <input type="url" bind:value={config.issuer} placeholder={t("example.identity_url")} autocomplete="off" />
          </label>
        {/if}

        <!-- 5. Client -->
        <label>
          <span>{t("sso.field.client_id")}</span>
          <input type="text" bind:value={config.client_id} autocomplete="off" readonly={managed.has("client_id")} data-testid="sso-client-id" />
          {#if managed.has("client_id")}<span class="sso-given">{t("common.state.set_by_environment")}</span>{/if}
        </label>
        <div class="sso-field">
          <span>{t("sso.field.client_secret")}</span>
          {#if managed.has("client_secret")}
            <input type="text" value={t("common.state.set_by_environment")} readonly />
          {:else if config.client_secret_set && !replacingSecret}
            <span class="sso-inline">
              <input type="text" value={t("common.state.stored")} readonly tabindex="-1" />
              <button type="button" class="btn secondary" onclick={() => (replacingSecret = true)}>{t("common.action.replace")}</button>
            </span>
          {:else}
            <input type="password" bind:value={secret} autocomplete="new-password" data-testid="sso-secret" />
          {/if}
        </div>
        <div class="sso-field sso-wide">
          <label class="checkbox">
            <input type="checkbox" bind:checked={expiryEnabled} />
            <span>{t("common.field.expiry_date")}</span>
          </label>
          {#if expiryEnabled}
            <input class="sso-date" type="date" bind:value={config.secret_expires_on} aria-label={t("sso.field.secret_expiry")} />
          {/if}
        </div>

        <!-- 6. Sign-in behaviour -->
        <label class="sso-wide">
          <span>{t("sso.section.behaviour")}</span>
          <select bind:value={config.behavior} data-testid="sso-behavior">
            <option value="redirect">{t("sso.behaviour.redirect")}</option>
            <option value="button">{t("sso.behaviour.button")}</option>
          </select>
        </label>
      </div>

      <!-- 7. Sign-out -->
      <label class="checkbox">
        <input type="checkbox" bind:checked={config.provider_logout} />
        <span>{t("sso.field.provider_logout")}</span>
      </label>

      <!-- 8. Account behaviour -->
      <div class="sso-group">
        <div class="setting-label">{t("sso.section.accounts")}</div>
        <label class="checkbox">
          <input type="checkbox" bind:checked={config.auto_create} data-testid="sso-auto-create" />
          <span>{t("sso.field.auto_create")}</span>
        </label>
        <label class="checkbox">
          <input type="checkbox" checked={linksByEmail} onchange={(event) => setLinkPolicy(event.currentTarget.checked, linksByUsername)} data-testid="sso-link-email" />
          <span>{t("sso.field.link_by_email")}</span>
        </label>
        <div class="sso-inline-row">
          <label class="checkbox">
            <input type="checkbox" bind:checked={config.orphan_auto_delete} data-testid="sso-orphan-delete" />
            <span>{t("sso.field.orphan_delete")}</span>
          </label>
          {#if config.orphan_auto_delete}
            <span class="sso-inline sso-days">
              <span>{t("sso.field.after")}</span>
              <input type="number" bind:value={config.orphan_days} min="1" max="3650" aria-label={t("sso.field.orphan_days")} />
              <span>{t("common.unit.days_dative")}</span>
            </span>
          {/if}
        </div>
      </div>

      <!-- 9. Directory -->
      <div class="sso-group">
        <div class="setting-label">{t("sso.section.directory")}</div>
        {#if config.provider === "generic"}
          <span class="muted small">{t("sso.directory.none")}</span>
        {:else}
          <label class="checkbox">
            <input type="checkbox" bind:checked={config.directory_enabled} data-testid="sso-directory" />
            <span>{t("sso.directory.read")}</span>
          </label>
          {#if config.directory_enabled}
            <div class="sso-inline-row">
              <label class="checkbox">
                <input type="checkbox" checked={config.directory_sync_minutes > 0}
                  onchange={(event) => { if (config) config.directory_sync_minutes = event.currentTarget.checked ? 60 : 0; }} />
                <span>{t("sso.directory.auto_sync")}</span>
              </label>
              {#if config.directory_sync_minutes > 0}
                <span class="sso-inline sso-days">
                  <span>{t("common.filter.all_lower")}</span>
                  <input type="number" bind:value={config.directory_sync_minutes} min="1" max="1440" aria-label={t("sso.directory.interval")} />
                  <span>{t("common.unit.minutes")}</span>
                </span>
              {/if}
            </div>
          {/if}
          {#if directory?.status.enabled}
            <span class="sso-directory-text" data-testid="sso-directory-status">
              {#if directory.status.error && !directory.status.fetched_at}
                {directory.status.error}
              {:else}
                {kindSummary(t("users.field.groups"), directory.status.groups)} ·
                {#if config.provider === "keycloak"}{kindSummary(t("sso.kind.realm_roles"), directory.status.roles)} · {/if}
                {kindSummary(kindPluralName("client_role", config.provider), directory.status.client_roles)}
                {#if directory.status.fetched_at} · <TimeAgo value={directory.status.fetched_at} />{/if}
              {/if}
            </span>
          {/if}
        {/if}
      </div>

      <!-- 10. Advanced -->
      <div class="sso-group">
        <button type="button" class="sso-toggle" aria-expanded={advancedOpen} onclick={() => (advancedOpen = !advancedOpen)} data-testid="sso-advanced">
          <span class="sso-caret" class:open={advancedOpen}>▸</span> {t("common.section.advanced")}
        </button>
        {#if advancedOpen}
          <div class="sso-grid">
            <label class="sso-wide">
              <span>{t("api_keys.field.scopes")}</span>
              <input type="text" bind:value={config.scopes} autocomplete="off" />
            </label>
            <label>
              <span>{t("sso.claims.groups")}</span>
              <input type="text" bind:value={config.groups_claim} autocomplete="off" />
            </label>
            {#if config.provider !== "entra"}
              <label>
                <span>{config.provider === "keycloak" ? t("sso.claims.realm_roles") : t("sso.claims.roles")}</span>
                <input type="text" bind:value={config.roles_claim} placeholder={config.provider === "keycloak" ? "realm_access.roles" : ""} autocomplete="off" />
              </label>
            {/if}
            <label>
              <span>{t("sso.claims.kind", { kind: kindPluralName("client_role", config.provider) })}</span>
              <input type="text" bind:value={config.client_roles_claim} autocomplete="off" />
            </label>
            <label>
              <span>{t("sso.claims.username")}</span>
              <input type="text" bind:value={config.username_claim} autocomplete="off" />
            </label>
            <label>
              <span>{t("sso.claims.name")}</span>
              <input type="text" bind:value={config.name_claim} autocomplete="off" />
            </label>
            <label>
              <span>{t("sso.claims.email")}</span>
              <input type="text" bind:value={config.email_claim} autocomplete="off" />
            </label>
            {#if config.provider !== "entra"}
              <label>
                <span>{t("sso.field.group_root")}</span>
                <input type="text" bind:value={config.groups_base} placeholder={t("example.group_base")} autocomplete="off" />
              </label>
            {/if}
            <label>
              <span>{t("sso.field.evaluate")}</span>
              <select bind:value={config.membership_sources}>
                <option value="groups_and_roles">{t("sso.evaluate.both")}</option>
                <option value="groups">{t("sso.evaluate.groups")}</option>
                <option value="roles">{t("sso.evaluate.roles")}</option>
              </select>
            </label>
            <label>
              <span>{t("sso.field.clock_skew")}</span>
              <input type="number" bind:value={config.clock_skew_seconds} min="0" max="120" />
            </label>
            <label>
              <span>{t("sso.field.max_session_hours")}</span>
              <input type="number" bind:value={config.max_session_hours} min="1" max="720" />
            </label>
            <label>
              <span>{t("sso.field.session_check")}</span>
              <input type="number" bind:value={config.recheck_minutes} min="0" max="1440" />
            </label>
          </div>

          <!-- Settings of earlier versions: visible while they apply. -->
          {#if stored.local_login_linked || stored.keep_manual_rights || stored.link_policy === "username" || stored.link_policy === "username_or_email" || stored.button_label}
            <div class="sso-group sso-legacy" data-testid="sso-legacy">
              <div class="setting-label">{t("sso.section.legacy")}</div>
              {#if stored.link_policy === "username" || stored.link_policy === "username_or_email"}
                <label class="checkbox">
                  <input type="checkbox" checked={linksByUsername} onchange={(event) => setLinkPolicy(linksByEmail, event.currentTarget.checked)} />
                  <span>{t("sso.legacy.link_by_username")}</span>
                </label>
              {/if}
              {#if stored.local_login_linked}
                <label class="checkbox">
                  <input type="checkbox" bind:checked={config.local_login_linked} />
                  <span>{t("sso.legacy.local_login_linked")}</span>
                </label>
              {/if}
              {#if stored.keep_manual_rights}
                <label class="checkbox">
                  <input type="checkbox" bind:checked={config.keep_manual_rights} />
                  <span>{t("sso.legacy.keep_manual_rights")}</span>
                </label>
              {/if}
              {#if stored.button_label}
                <label class="sso-legacy-field">
                  <span>{t("sso.field.button_label")}</span>
                  <input type="text" bind:value={config.button_label} placeholder={t("sso.button.sign_in_with", { name: displayName })} maxlength="80" />
                </label>
              {/if}
            </div>
          {/if}
        {/if}
      </div>

      <!-- Result of the last check -->
      {#if check}
        <ul class="sso-check" data-testid="sso-check">
          <li class:ok={check.discovery.ok} class:bad={!check.discovery.ok}>
            <span class="sso-check-name">{t("sso.check.discovery")}</span>
            <span class="sso-check-detail">{check.discovery.ok ? "Ja" : check.discovery.detail}</span>
          </li>
          <li class:ok={check.client.ok} class:bad={!check.client.ok && !check.client.skipped} class:open={check.client.skipped}>
            <span class="sso-check-name">{t("sso.check.client_auth")}</span>
            <span class="sso-check-detail">{check.client.ok ? "Ja" : check.client.detail}</span>
          </li>
          {#if check.directory}
            <li class:ok={check.directory.groups.read || check.directory.client_roles.read} class:bad={!check.directory.groups.read && !check.directory.client_roles.read}>
              <span class="sso-check-name">{t("sso.check.directory")}</span>
              <span class="sso-check-detail">
                {#if check.directory.error && !check.directory.fetched_at}
                  {check.directory.error}
                {:else}
                  {kindSummary(t("users.field.groups"), check.directory.groups)} ·
                  {#if config.provider === "keycloak"}{kindSummary(t("sso.kind.realm_roles"), check.directory.roles)} · {/if}
                  {kindSummary(kindPluralName("client_role", config.provider), check.directory.client_roles)}
                {/if}
              </span>
            </li>
          {/if}
          {#if stored.login_tested}
            <li class="ok">
              <span class="sso-check-name">{t("sso.test.done")}</span>
              <span class="sso-check-detail"><TimeAgo value={stored.login_tested_at} /></span>
            </li>
          {/if}
        </ul>
      {/if}

      <!-- 11. Buttons -->
      <div class="sso-actions">
        <button type="button" class="btn primary" disabled={busy !== "" || !dirty} onclick={save} data-testid="sso-save">
          {busy === "save" ? "…" : t("common.action.save")}
        </button>
        <button type="button" class="btn secondary" disabled={busy !== ""} onclick={runCheck} data-testid="sso-check-button">
          {busy === "check" ? "…" : t("sso.action.check")}
        </button>
        <button type="button" class="btn secondary" disabled={busy !== ""} onclick={startLoginTest} data-testid="sso-login-test">
          {busy === "login-test" ? t("sso.test.waiting") : t("sso.test.start")}
        </button>
        {#if directoryActive}
          <button type="button" class="btn secondary" disabled={busy !== ""} onclick={syncDirectory} data-testid="sso-sync">
            {busy === "sync" ? "…" : t("sso.directory.sync")}
          </button>
          <button type="button" class="btn secondary" disabled={busy !== ""} onclick={() => (provisionOpen = true)} data-testid="sso-provision">
            {t("sso.provision.open")}
          </button>
        {/if}
        <button type="button" class="btn secondary" disabled={busy !== ""} onclick={() => (orphansOpen = true)} data-testid="sso-orphans">
          {t("sso.orphans.open")}
        </button>
      </div>
    </div>
  </section>

  <!-- 12. Setup at the provider -->
  <ProviderSetupPanel {config} legacy={stored.legacy_paths} oncopy={copy} onswitch={() => (newAddressesOpen = true)} />

  <!-- 13. Permissions -->
  <Assignments
    {config}
    directoryActive={directoryActive}
    version={assignmentsVersion}
    onpolicy={setAccessPolicy}
  />

  <!-- 14. Local sign-in -->
  <section class="section">
    <div class="card sso-local">
      <span class="setting-label">{t("sso.local_sign_in")}</span>
      <code class="sso-local-value" title={stored.addresses.local_login}>{stored.addresses.local_login}</code>
      <button type="button" class="btn ghost small" onclick={() => copy(stored?.addresses.local_login ?? "")}>{t("common.action.copy")}</button>
    </div>
  </section>

  <ConfirmDialog
    bind:open={failedCheckOpen}
    title={t("sso.check.failed_title")}
    warning={check && !check.discovery.ok ? check.discovery.detail : check?.client.detail}
    confirmLabel={t("common.action.disable")}
    cancelLabel={t("sso.check.keep_active")}
    danger
    onconfirm={() => { failedCheckOpen = false; void run("active", () => setActive(false)); }}
    oncancel={() => (failedCheckOpen = false)}
  >
    <p>{t("sso.check.keep_active_question")}</p>
  </ConfirmDialog>

  <ConfirmDialog
    bind:open={newAddressesOpen}
    title={t("sso.setup.switch_title")}
    confirmLabel={t("sso.setup.switch")}
    busy={busy === "addresses"}
    onconfirm={useNewAddresses}
    oncancel={() => (newAddressesOpen = false)}
  >
    <p>{t("sso.setup.switch_hint")}</p>
  </ConfirmDialog>

  <LoginTestDialog bind:open={loginTestOpen} result={loginTest} provider={config.provider} />
  <OrphansDialog bind:open={orphansOpen} directory={directoryActive} />
  <ProvisionDialog bind:open={provisionOpen} provider={config.provider} />
{/if}

<style>
  .sso-card { display: grid; gap: 1.1rem; }
  .sso-card :global(.message) { margin: 0; }
  .sso-status { display: flex; align-items: center; justify-content: space-between; gap: 1rem; flex-wrap: wrap; }
  .sso-switch { margin: 0; font-weight: 600; }
  .sso-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .9rem 1rem; }
  .sso-grid label, .sso-field, .sso-legacy-field { display: grid; gap: .3rem; font-size: 12.5px; font-weight: 550; min-width: 0; align-content: start; }
  .sso-grid input, .sso-grid select { width: 100%; }
  .sso-grid label.checkbox, .sso-field label.checkbox { display: flex; align-items: center; gap: .5rem; font-weight: 550; margin: 0; }
  .sso-grid label.checkbox input { width: auto; }
  .sso-wide { grid-column: 1 / -1; }
  .sso-date { max-width: 14rem; }
  .sso-given { font-weight: 400; color: var(--text-muted); font-size: 12px; }
  .sso-inline { display: flex; gap: .5rem; align-items: center; }
  .sso-inline input { flex: 1; min-width: 0; }
  .sso-inline-row { display: flex; gap: 1rem; align-items: center; flex-wrap: wrap; }
  .sso-days { font-size: 12.5px; color: var(--text-muted); }
  .sso-days input { width: 5.5rem; flex: none; }
  .sso-group { display: grid; gap: .5rem; }
  .sso-group :global(.checkbox) { margin: 0; }
  .sso-legacy { padding-top: .9rem; border-top: 1px solid var(--border); }
  .sso-directory-text { font-size: 12.5px; color: var(--text-muted); overflow-wrap: anywhere; }
  .sso-toggle { background: none; border: 0; padding: 0; font: inherit; font-weight: 600; font-size: 13px; color: var(--text); cursor: pointer; text-align: left; display: inline-flex; gap: .4rem; align-items: center; justify-self: start; }
  .sso-toggle:hover { color: var(--accent); }
  .sso-caret { display: inline-block; transition: transform .12s; color: var(--text-muted); }
  .sso-caret.open { transform: rotate(90deg); }
  .sso-check { list-style: none; margin: 0; padding: .2rem 0 0; display: grid; gap: .35rem; border-top: 1px solid var(--border); padding-top: .9rem; }
  .sso-check li { display: grid; grid-template-columns: 210px minmax(0, 1fr); gap: .75rem; font-size: 12.5px; padding-left: .7rem; border-left: 3px solid var(--border-strong); }
  .sso-check li.ok { border-left-color: var(--ok); }
  .sso-check li.bad { border-left-color: var(--critical); }
  .sso-check li.open { border-left-color: var(--warn); }
  .sso-check-name { font-weight: 600; }
  .sso-check-detail { overflow-wrap: anywhere; color: var(--text-muted); }
  .sso-actions { display: flex; gap: .5rem; flex-wrap: wrap; padding-top: .9rem; border-top: 1px solid var(--border); }
  .sso-local { display: grid; grid-template-columns: 210px minmax(0, 1fr) auto; gap: .75rem; align-items: center; font-size: 12.5px; }
  .sso-local-value { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  @media (max-width: 760px) {
    .sso-grid { grid-template-columns: 1fr; }
    .sso-check li, .sso-local { grid-template-columns: 1fr; gap: .2rem; }
    .sso-actions :global(.btn) { flex: 1 1 100%; }
  }
</style>
