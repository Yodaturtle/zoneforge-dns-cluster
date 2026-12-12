<script lang="ts">
  import { t } from "$lib/i18n";
  import { api, ApiError, withStepUp } from "$lib/api/client";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import { auth } from "$lib/auth/auth.store.svelte";
  import { mailMode } from "$lib/stores/mail.store.svelte";
  import { formatDay } from "$lib/formatting/date";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import Modal from "$lib/components/Modal.svelte";
  import TimeAgo from "$lib/components/TimeAgo.svelte";
  import MailLogDialog from "./MailLogDialog.svelte";
  import TestMailDialog from "./TestMailDialog.svelte";
  import MailSetupPanel from "./MailSetupPanel.svelte";
  import {
    checkDetail, checkStepLabel, modeLabel, statusLabel, statusTone, transportLabel,
    type AccountType, type CheckResult, type MailMode, type MailSettings, type Route, type Transport,
  } from "./mail-admin";

  let stored = $state<MailSettings | null>(null);
  let loading = $state(true);
  let busy = $state<"" | "save" | "check" | "mode" | "connect" | "disconnect">("");
  let check = $state<CheckResult | null>(null);

  // Form values.
  let transport = $state<Transport>("smtp");
  let fromEmail = $state("");
  let fromName = $state("");
  let replyEnabled = $state(false);
  let replyTo = $state("");
  let smtpHost = $state("");
  let smtpPort = $state(587);
  let smtpSecurity = $state<"starttls" | "tls" | "none">("starttls");
  let smtpAuth = $state(false);
  let smtpUsername = $state("");
  let smtpPassword = $state("");
  let replacingPassword = $state(false);
  let tenantId = $state("");
  let m365ClientId = $state("");
  let m365Secret = $state("");
  let replacingM365Secret = $state(false);
  let m365ExpiryEnabled = $state(false);
  let m365Expiry = $state("");
  let objectId = $state("");
  let accountType = $state<AccountType>("organizations");
  let accountClientId = $state("");
  let accountSecret = $state("");
  let replacingAccountSecret = $state(false);
  let accountExpiryEnabled = $state(false);
  let accountExpiry = $state("");
  let route = $state<Route>("graph");
  let accountSmtpHost = $state("");

  let logOpen = $state(false);
  let testOpen = $state(false);
  let keepActiveOpen = $state(false);

  function accept(next: MailSettings) {
    stored = next;
    mailMode.set(next.mode);
    transport = next.transport;
    fromEmail = next.from_email;
    fromName = next.from_name;
    replyTo = next.reply_to;
    replyEnabled = next.reply_to !== "";
    smtpHost = next.smtp.host;
    smtpPort = next.smtp.port || 587;
    smtpSecurity = next.smtp.security;
    smtpAuth = next.smtp.auth;
    smtpUsername = next.smtp.username;
    smtpPassword = "";
    replacingPassword = false;
    tenantId = next.m365.tenant_id;
    m365ClientId = next.m365.client_id;
    m365Secret = "";
    replacingM365Secret = false;
    m365Expiry = next.m365.secret_expires_on;
    m365ExpiryEnabled = next.m365.secret_expires_on !== "";
    objectId = next.m365.object_id;
    accountType = next.account.account_type;
    accountClientId = next.account.client_id;
    accountSecret = "";
    replacingAccountSecret = false;
    accountExpiry = next.account.secret_expires_on;
    accountExpiryEnabled = next.account.secret_expires_on !== "";
    route = next.account.route;
    accountSmtpHost = next.account.smtp_host;
  }

  async function load() {
    loading = true;
    try {
      const result = await api.get<{ settings: MailSettings }>("/api/v1/mail/settings");
      accept(result.settings);
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("mail.error.load_failed"));
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void load();
    const query = new URLSearchParams(window.location.search);
    if (query.get("account") === "connected") toasts.ok(t("mail.account.connected_toast"));
    const failure = query.get("account_error");
    if (failure) toasts.error(t("mail.account.connect_failed", { reason: connectFailure(failure) }));
    if (query.has("account") || failure) history.replaceState(null, "", window.location.pathname);
  });

  function connectFailure(code: string): string {
    switch (code) {
      case "denied": return t("mail.account.failure.denied");
      case "not_signed_in": return t("mail.account.failure.not_signed_in");
      case "binding": return t("mail.account.failure.binding");
      default: return t("mail.account.failure.other");
    }
  }

  function secretField(value: string, replacing: boolean): string | null {
    return replacing && value !== "" ? value : null;
  }

  function payload() {
    return {
      transport,
      from_email: fromEmail,
      from_name: fromName,
      reply_to: replyEnabled ? replyTo : "",
      smtp_host: smtpHost,
      smtp_port: Number(smtpPort) || 587,
      smtp_security: smtpSecurity,
      smtp_auth: smtpAuth,
      smtp_username: smtpUsername,
      smtp_password: stored?.smtp.password_set ? secretField(smtpPassword, replacingPassword) : (smtpPassword || null),
      m365_tenant_id: tenantId,
      m365_client_id: m365ClientId,
      m365_client_secret: stored?.m365.secret_set ? secretField(m365Secret, replacingM365Secret) : (m365Secret || null),
      m365_secret_expires_on: m365ExpiryEnabled ? m365Expiry : "",
      m365_object_id: objectId,
      account_type: accountType,
      account_client_id: accountClientId,
      account_client_secret: stored?.account.secret_set ? secretField(accountSecret, replacingAccountSecret) : (accountSecret || null),
      account_secret_expires_on: accountExpiryEnabled ? accountExpiry : "",
      account_route: route,
      account_smtp_host: accountSmtpHost,
    };
  }

  async function save() {
    busy = "save";
    try {
      const result = await withStepUp(() => api.put<{
        settings: MailSettings; changed_areas: string[]; reconnect_needed: boolean; check?: CheckResult;
      }>("/api/v1/mail/settings", payload()));
      accept(result.settings);
      if (result.check) {
        check = result.check;
        if (!result.check.ok) keepActiveOpen = true;
      }
      if (result.reconnect_needed) toasts.warn(t("mail.account.reconnect_needed"));
      else if (!result.check || result.check.ok) toasts.ok(t("mail.message.saved"));
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("mail.error.save_failed"));
    } finally {
      busy = "";
    }
  }

  async function runCheck() {
    busy = "check";
    try {
      const result = await api.post<{ check: CheckResult; settings: MailSettings }>("/api/v1/mail/check", {});
      check = result.check;
      if (stored) stored = result.settings;
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("mail.error.check_failed"));
    } finally {
      busy = "";
    }
  }

  async function setMode(next: MailMode) {
    if (!stored || next === stored.mode) return;
    busy = "mode";
    try {
      const result = await withStepUp(() =>
        api.post<{ settings: MailSettings; check?: CheckResult }>("/api/v1/mail/mode", { mode: next }));
      stored = result.settings;
      mailMode.set(result.settings.mode);
      if (result.check) check = result.check;
      toasts.ok(t("mail.message.mode_set", { mode: modeLabel(result.settings.mode) }));
    } catch (error) {
      if (error instanceof ApiError && error.code === "mail_check_failed") {
        const body = error.payload as { check?: CheckResult };
        if (body.check) check = body.check;
      }
      toasts.error(error instanceof Error ? error.message : t("mail.error.mode_failed"));
    } finally {
      busy = "";
    }
  }

  async function keepActive(keep: boolean) {
    keepActiveOpen = false;
    if (!keep) await setMode("off");
  }

  async function connect() {
    busy = "connect";
    try {
      const result = await withStepUp(() => api.post<{ url: string }>("/api/v1/mail/account/connect", {}));
      window.location.assign(result.url);
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("mail.error.connect_failed_generic"));
      busy = "";
    }
  }

  async function disconnect() {
    busy = "disconnect";
    try {
      const result = await withStepUp(() => api.post<{ settings: MailSettings }>("/api/v1/mail/account/disconnect", {}));
      accept(result.settings);
      toasts.ok(t("mail.account.disconnected"));
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("mail.error.save_failed"));
    } finally {
      busy = "";
    }
  }

  function onSecurityChange(next: "starttls" | "tls" | "none") {
    const defaults: Record<string, number> = { starttls: 587, tls: 465, none: 25 };
    if (Object.values(defaults).includes(Number(smtpPort))) smtpPort = defaults[next];
    smtpSecurity = next;
  }

  function onAccountTypeChange(next: AccountType) {
    const businessHost = "smtp.office365.com";
    const consumerHost = "smtp-mail.outlook.com";
    if (accountSmtpHost === businessHost || accountSmtpHost === consumerHost || accountSmtpHost === "") {
      accountSmtpHost = next === "consumers" ? consumerHost : businessHost;
    }
    accountType = next;
  }

  async function copy(value: string) {
    try {
      await navigator.clipboard.writeText(value);
      toasts.ok(t("common.message.copied"));
    } catch {
      toasts.error(t("common.error.copy_failed"));
    }
  }

  let isMicrosoft = $derived(transport === "m365_app" || transport === "ms_account");
  let appName = $derived(auth.instance?.instance_name || "Zoneforge");
</script>

{#if loading}
  <LoadingState what={t("settings.tab.mail")} rows={6} />
{:else if stored}
  <section class="section" data-testid="mail-settings">
    <div class="card mail-card">
      <!-- 1. Status and operating mode -->
      <div class="mail-status">
        <span class="badge {statusTone(stored.status)}" data-testid="mail-status">{statusLabel(stored.status)}</span>
        <label class="mail-mode">
          <span>{t("mail.field.mode")}</span>
          <select value={stored.mode} disabled={busy !== ""} onchange={(event) => {
            const next = event.currentTarget.value as MailMode;
            event.currentTarget.value = stored?.mode ?? "off";
            void setMode(next);
          }} data-testid="mail-mode">
            <option value="off">{t("mail.mode.off")}</option>
            <option value="simulation">{t("mail.mode.simulation")}</option>
            <option value="live">{t("mail.mode.live")}</option>
          </select>
        </label>
      </div>

      {#if !stored.callback_url}
        <p class="message warn">{t("mail.warning.no_public_url")}</p>
      {/if}
      {#if stored.mode === "simulation"}
        <p class="message warn">{t("mail.banner.simulation")}</p>
      {/if}
      {#if transport === "ms_account" && stored.account.token_expired}
        <p class="message critical">{t("mail.account.expired")}</p>
      {/if}
      {#if transport === "m365_app" && stored.m365.secret_expires_on}
        {@const days = (new Date(stored.m365.secret_expires_on).getTime() - Date.now()) / 86400000}
        {#if days <= 30}<p class="message warn">{t("mail.warning.secret_expires", { date: formatDay(stored.m365.secret_expires_on) })}</p>{/if}
      {/if}
      {#if transport === "ms_account" && stored.account.secret_expires_on}
        {@const days = (new Date(stored.account.secret_expires_on).getTime() - Date.now()) / 86400000}
        {#if days <= 30}<p class="message warn">{t("mail.warning.secret_expires", { date: formatDay(stored.account.secret_expires_on) })}</p>{/if}
      {/if}

      <div class="mail-grid">
        <!-- 2. Sender -->
        {#if transport === "ms_account"}
          <label>
            <span>{t("mail.field.from_email")}</span>
            <input type="text" value={stored.account.account || "–"} readonly tabindex="-1" />
          </label>
        {:else}
          <label>
            <span>{transport === "m365_app" ? t("mail.field.mailbox") : t("mail.field.from_email")}</span>
            <input type="email" bind:value={fromEmail} placeholder={t("example.sender")} autocomplete="off" data-testid="mail-from" />
          </label>
        {/if}
        <label>
          <span>{t("mail.field.from_name")}</span>
          <input type="text" bind:value={fromName} maxlength="120" placeholder={appName} />
        </label>
        <div class="mail-field mail-wide">
          <label class="checkbox">
            <input type="checkbox" bind:checked={replyEnabled} />
            <span>{t("mail.field.reply_to")}</span>
          </label>
          {#if replyEnabled}
            <input type="email" bind:value={replyTo} placeholder={t("example.reply_to")} aria-label={t("mail.field.reply_to")} class="mail-half" />
          {/if}
        </div>

        <!-- 3. Transport -->
        <label class="mail-wide">
          <span>{t("mail.field.transport")}</span>
          <select bind:value={transport} data-testid="mail-transport">
            <option value="smtp">{t("mail.transport.smtp")}</option>
            <option value="m365_app">{t("mail.transport.m365_app")}</option>
            <option value="ms_account">{t("mail.transport.ms_account")}</option>
          </select>
        </label>

        <!-- 4. Fields of the transport -->
        {#if transport === "smtp"}
          <label>
            <span>{t("mail.field.smtp_host")}</span>
            <input type="text" bind:value={smtpHost} placeholder={t("example.smtp_host")} autocomplete="off" data-testid="mail-smtp-host" />
          </label>
          <div class="mail-pair">
            <label>
              <span>{t("mail.field.port")}</span>
              <input type="number" min="1" max="65535" bind:value={smtpPort} data-testid="mail-smtp-port" />
            </label>
            <label>
              <span>{t("mail.field.security")}</span>
              <select value={smtpSecurity} onchange={(event) => onSecurityChange(event.currentTarget.value as "starttls" | "tls" | "none")} data-testid="mail-smtp-security">
                <option value="starttls">{t("mail.security.starttls")}</option>
                <option value="tls">{t("mail.security.tls")}</option>
                <option value="none">{t("mail.security.none")}</option>
              </select>
            </label>
          </div>
          {#if smtpSecurity === "none"}
            <p class="message warn mail-wide">{t("mail.warning.no_encryption")}</p>
          {/if}
          <div class="mail-field mail-wide">
            <label class="checkbox">
              <input type="checkbox" bind:checked={smtpAuth} data-testid="mail-smtp-auth" />
              <span>{t("mail.field.auth_required")}</span>
            </label>
          </div>
          {#if smtpAuth}
            <label>
              <span>{t("mail.field.username")}</span>
              <input type="text" bind:value={smtpUsername} autocomplete="off" />
            </label>
            <div class="mail-field">
              <span>{t("mail.field.password")}</span>
              {#if stored.smtp.password_from_env}
                <input type="text" value={t("common.state.set_by_environment")} readonly tabindex="-1" />
              {:else if stored.smtp.password_set && !replacingPassword}
                <span class="mail-inline">
                  <input type="text" value={t("common.state.stored")} readonly tabindex="-1" />
                  <button type="button" class="btn secondary" onclick={() => (replacingPassword = true)}>{t("common.action.replace")}</button>
                </span>
              {:else}
                <input type="password" bind:value={smtpPassword} autocomplete="new-password" data-testid="mail-smtp-password" />
              {/if}
            </div>
          {/if}
        {:else if transport === "m365_app"}
          <label>
            <span>{t("mail.field.tenant_id")}</span>
            <input type="text" bind:value={tenantId} autocomplete="off" />
          </label>
          <label>
            <span>{t("mail.field.client_id")}</span>
            <input type="text" bind:value={m365ClientId} autocomplete="off" />
          </label>
          <div class="mail-field">
            <span>{t("mail.field.client_secret")}</span>
            {#if stored.m365.secret_from_env}
              <input type="text" value={t("common.state.set_by_environment")} readonly tabindex="-1" />
            {:else if stored.m365.secret_set && !replacingM365Secret}
              <span class="mail-inline">
                <input type="text" value={t("common.state.stored")} readonly tabindex="-1" />
                <button type="button" class="btn secondary" onclick={() => (replacingM365Secret = true)}>{t("common.action.replace")}</button>
              </span>
            {:else}
              <input type="password" bind:value={m365Secret} autocomplete="new-password" />
            {/if}
          </div>
          <label>
            <span>{t("mail.field.object_id")}</span>
            <input type="text" bind:value={objectId} autocomplete="off" />
          </label>
          <div class="mail-field mail-wide">
            <label class="checkbox">
              <input type="checkbox" bind:checked={m365ExpiryEnabled} />
              <span>{t("common.field.expiry_date")}</span>
            </label>
            {#if m365ExpiryEnabled}
              <input class="mail-date" type="date" bind:value={m365Expiry} aria-label={t("common.field.expiry_date")} />
            {/if}
          </div>
        {:else}
          <label>
            <span>{t("mail.field.account_type")}</span>
            <select value={accountType} onchange={(event) => onAccountTypeChange(event.currentTarget.value as AccountType)}>
              <option value="organizations">{t("mail.account_type.organizations")}</option>
              <option value="consumers">{t("mail.account_type.consumers")}</option>
              <option value="common">{t("mail.account_type.common")}</option>
            </select>
          </label>
          <label>
            <span>{t("mail.field.client_id")}</span>
            <input type="text" bind:value={accountClientId} autocomplete="off" />
          </label>
          <div class="mail-field">
            <span>{t("mail.field.client_secret")}</span>
            {#if stored.account.secret_from_env}
              <input type="text" value={t("common.state.set_by_environment")} readonly tabindex="-1" />
            {:else if stored.account.secret_set && !replacingAccountSecret}
              <span class="mail-inline">
                <input type="text" value={t("common.state.stored")} readonly tabindex="-1" />
                <button type="button" class="btn secondary" onclick={() => (replacingAccountSecret = true)}>{t("common.action.replace")}</button>
              </span>
            {:else}
              <input type="password" bind:value={accountSecret} autocomplete="new-password" />
            {/if}
          </div>
          <label>
            <span>{t("mail.field.route")}</span>
            <select bind:value={route}>
              <option value="graph">{t("mail.route.graph")}</option>
              <option value="smtp">{t("mail.route.smtp")}</option>
            </select>
          </label>
          {#if route === "smtp"}
            <label>
              <span>{t("mail.field.smtp_host")}</span>
              <input type="text" bind:value={accountSmtpHost} autocomplete="off" />
            </label>
          {/if}
          <div class="mail-field mail-wide">
            <label class="checkbox">
              <input type="checkbox" bind:checked={accountExpiryEnabled} />
              <span>{t("common.field.expiry_date")}</span>
            </label>
            {#if accountExpiryEnabled}
              <input class="mail-date" type="date" bind:value={accountExpiry} aria-label={t("common.field.expiry_date")} />
            {/if}
          </div>
          <div class="mail-account mail-wide" data-testid="mail-account">
            {#if stored.account.connected}
              <span class="mail-account-state">
                {t("mail.account.connected_as", { account: stored.account.account })}
                {#if stored.account.connected_route && stored.account.connected_route !== route}
                  <span class="badge warn">{t("mail.account.reconnect_needed_short")}</span>
                {/if}
              </span>
              <button type="button" class="btn secondary" disabled={busy !== ""} onclick={connect}>{t("mail.account.reconnect")}</button>
              <button type="button" class="btn secondary" disabled={busy !== ""} onclick={disconnect}>{t("mail.account.disconnect")}</button>
            {:else}
              <span class="mail-account-state muted">{t("mail.account.not_connected")}</span>
              <button type="button" class="btn secondary" disabled={busy !== "" || !stored.account.secret_set || !stored.account.client_id || !stored.callback_url} onclick={connect}>{t("mail.account.connect")}</button>
            {/if}
          </div>
        {/if}

      </div>

      {#if check}
        <ul class="mail-check" data-testid="mail-check">
          {#each check.steps as step (step.step)}
            <li class={step.ok ? "ok" : "bad"}>
              <span class="mail-check-name">{checkStepLabel(step.step)}</span>
              <span class="mail-check-detail">{step.ok ? t("mail.check.passed") : checkDetail(step)}</span>
            </li>
          {/each}
        </ul>
      {:else if stored.last_check.at}
        <p class="muted small">
          {stored.last_check.ok ? t("mail.check.last_ok") : t("mail.check.last_failed")} <TimeAgo value={stored.last_check.at} />
        </p>
      {/if}

      <!-- 6. Actions -->
      <div class="mail-actions">
        <button type="button" class="btn primary" disabled={busy !== ""} onclick={save} data-testid="mail-save">{busy === "save" ? t("common.state.saving") : t("common.action.save")}</button>
        <button type="button" class="btn secondary" disabled={busy !== ""} onclick={runCheck} data-testid="mail-check-run">{busy === "check" ? t("common.state.checking") : t("mail.action.check")}</button>
        <button type="button" class="btn secondary" disabled={busy !== ""} onclick={() => (testOpen = true)} data-testid="mail-test-open">{t("mail.action.test")}</button>
        <button type="button" class="btn secondary" onclick={() => (logOpen = true)} data-testid="mail-log-open">{t("mail.action.log")}</button>
      </div>
    </div>
  </section>

  <!-- 7. Setup at the provider -->
  {#if isMicrosoft}
    <MailSetupPanel settings={{ ...stored, transport }} form={{ from: fromEmail, clientId: transport === "m365_app" ? m365ClientId : accountClientId, objectId, route, accountType }} {appName} oncopy={copy} />
  {/if}

  <MailLogDialog bind:open={logOpen} />
  <TestMailDialog bind:open={testOpen} transport={transportLabel(stored.transport)} />

  <Modal bind:open={keepActiveOpen} title={t("mail.keep_active.title")} confirmLabel={t("mail.keep_active.keep")} cancelLabel={t("mail.keep_active.switch_off")}
    onconfirm={() => keepActive(true)} oncancel={() => keepActive(false)}>
    <p>{t("mail.keep_active.question")}</p>
  </Modal>
{/if}

<style>
  .mail-card { display: grid; gap: 1.1rem; }
  .mail-card :global(.message) { margin: 0; }
  .mail-status { display: flex; align-items: center; justify-content: space-between; gap: 1rem; flex-wrap: wrap; }
  .mail-mode { display: flex; align-items: center; gap: .6rem; font-size: 12.5px; font-weight: 550; }
  .mail-mode select { width: 12rem; }
  .mail-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .9rem 1rem; }
  .mail-grid label, .mail-field { display: grid; gap: .3rem; font-size: 12.5px; font-weight: 550; min-width: 0; align-content: start; }
  .mail-grid input, .mail-grid select { width: 100%; }
  .mail-grid label.checkbox, .mail-field label.checkbox { display: flex; align-items: center; gap: .5rem; font-weight: 550; margin: 0; }
  .mail-grid label.checkbox input { width: auto; }
  .mail-wide { grid-column: 1 / -1; }
  .mail-half { max-width: calc(50% - .5rem); }
  .mail-date { max-width: 14rem; }
  .mail-pair { display: grid; grid-template-columns: 7rem minmax(0, 1fr); gap: 1rem; }
  .mail-inline { display: flex; gap: .5rem; align-items: center; }
  .mail-inline input { flex: 1; min-width: 0; }
  .mail-account { display: flex; gap: .5rem; align-items: center; flex-wrap: wrap; padding: .7rem 0 0; border-top: 1px solid var(--border); }
  .mail-account-state { flex: 1 1 18rem; font-size: 12.5px; display: flex; gap: .5rem; align-items: center; }
  .mail-check { list-style: none; margin: 0; display: grid; gap: .35rem; border-top: 1px solid var(--border); padding: .9rem 0 0; }
  .mail-check li { display: grid; grid-template-columns: 210px minmax(0, 1fr); gap: .75rem; font-size: 12.5px; padding-left: .7rem; border-left: 3px solid var(--border-strong); }
  .mail-check li.ok { border-left-color: var(--ok); }
  .mail-check li.bad { border-left-color: var(--critical); }
  .mail-check-name { font-weight: 600; }
  .mail-check-detail { overflow-wrap: anywhere; color: var(--text-muted); }
  .mail-actions { display: flex; gap: .5rem; flex-wrap: wrap; padding-top: .9rem; border-top: 1px solid var(--border); }
  @media (max-width: 760px) {
    .mail-grid { grid-template-columns: 1fr; }
    .mail-half { max-width: none; }
    .mail-check li { grid-template-columns: 1fr; gap: .2rem; }
    .mail-actions :global(.btn) { flex: 1 1 100%; }
  }
</style>
