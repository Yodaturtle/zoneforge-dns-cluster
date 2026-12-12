<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { t, LANGUAGES, SOURCE_LANGUAGE, isLanguage } from "$lib/i18n";
  import { api } from "$lib/api/client";
  import { auth } from "$lib/auth/auth.store.svelte";
  import { preferences } from "$lib/stores/preferences.store.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";

  import PageHeader from "$lib/components/PageHeader.svelte";
  import Tabs from "$lib/components/Tabs.svelte";
  import Field from "$lib/components/Field.svelte";
  import StatusBadge from "$lib/components/StatusBadge.svelte";
  import TimeAgo from "$lib/components/TimeAgo.svelte";
  import Modal from "$lib/components/Modal.svelte";
  import ConfirmDialog from "$lib/components/ConfirmDialog.svelte";
  import { passkeySupportProblem, passkeysSupported, registerPasskey } from "./passkeys";

  interface Passkey {
    id: string; name: string; created_at: string; last_used_at: string; clone_warning: boolean;
  }

  let tab = $state("appearance");
  let passkeys = $state<Passkey[]>([]);
  let removingPasskey = $state<Passkey | null>(null);
  let removePasskeyOpen = $state(false);
  let removePasskeyBusy = $state(false);
  const passkeySort = new TableSort<Passkey>({
    name: (passkey) => passkey.name,
    status: (passkey) => passkey.clone_warning,
    created: (passkey) => passkey.created_at,
    used: (passkey) => passkey.last_used_at,
  }, "name", ["created", "used"]);

  async function removePasskey() {
    if (!removingPasskey) return;
    removePasskeyBusy = true;
    try {
      await api.delete(`/api/v1/account/passkeys/${removingPasskey.id}`);
      toasts.ok(t("account.passkey.removed"));
      removePasskeyOpen = false;
      await loadPasskeys();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("account.passkey.remove_failed"));
    } finally {
      removePasskeyBusy = false;
    }
  }
  let passkeysAvailable = $state(false);

  let passkeyName = $state("");
  let addPasskeyOpen = $state(false);

  // Keep server and browser diagnostics separate so an unavailable passkey
  // setup explains the actual configuration problem instead of hiding it.
  let passkeyStatus = $state<{
    available: boolean;
    reason?: string;
    public_url?: string;
    origin?: string;
    rp_id?: string;
  } | null>(null);

  let browserPasskeyProblem = $derived(passkeySupportProblem());
  let passkeyOriginMismatch = $derived.by(() => {
    if (typeof window === "undefined" || !passkeyStatus?.origin) return "";
    return window.location.origin === passkeyStatus.origin
      ? ""
      : t("account.passkey.origin_mismatch_detail", { expected: passkeyStatus.origin, actual: window.location.origin });
  });

  // These field names mirror the server response. Keeping the contract explicit
  // prevents setup data from silently disappearing in the UI.
  interface TotpBegin {
    secret: string;
    provisioning_uri: string;
    next_step: string;
  }
  let totpSetup = $state<TotpBegin | null>(null);
  let totpCode = $state("");
  let recoveryCodes = $state<string[]>([]);

  let currentPassword = $state("");
  let newPassword = $state("");
  let repeatPassword = $state("");
  let busy = $state(false);

  async function loadPasskeys() {
    try {
      const result = await api.get<{ passkeys: Passkey[]; available: boolean }>("/api/v1/account/passkeys");
      passkeys = result.passkeys ?? [];
      passkeysAvailable = result.available;
    } catch {
      passkeysAvailable = false;
    }
  }

  $effect(() => { void loadPasskeys(); });

  $effect(() => {
    void api.get<{ available: boolean; reason?: string; public_url?: string; origin?: string; rp_id?: string }>("/api/v1/account/passkeys/status")
      .then((result) => (passkeyStatus = result))
      .catch(() => (passkeyStatus = null));
  });

  async function addPasskey() {
    const supportProblem = passkeySupportProblem();
    if (supportProblem || !passkeysSupported()) {
      toasts.error(supportProblem ?? t("account.passkey.browser_unsupported"));
      return;
    }

    busy = true;
    try {
      await registerPasskey(passkeyName);
      toasts.ok(t("account.passkey.registered"));
      addPasskeyOpen = false;
      passkeyName = "";
      await loadPasskeys();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("account.passkey.register_failed"));
    } finally {
      busy = false;
    }
  }

  async function beginTotp() {
    busy = true;
    try {
      totpSetup = await api.post<TotpBegin>("/api/v1/account/totp");
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("account.error.setup_failed"));
    } finally {
      busy = false;
    }
  }

  async function confirmTotp() {
    busy = true;
    try {
      const result = await api.post<{ recovery_codes: string[] }>(
        "/api/v1/account/totp/confirm", { code: totpCode });
      recoveryCodes = result.recovery_codes ?? [];
      totpSetup = null;
      totpCode = "";
      toasts.ok(t("account.mfa.enabled"));
      await auth.load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("account.mfa.code_rejected"));
    } finally {
      busy = false;
    }
  }

  // Disabling and new recovery codes require a valid code.
  let factorDialog = $state<"" | "disable" | "recovery">("");
  let factorDialogOpen = $state(false);
  let factorCode = $state("");

  function askFactorCode(action: "disable" | "recovery") {
    factorDialog = action;
    factorCode = "";
    factorDialogOpen = true;
  }

  async function submitFactorCode() {
    const code = factorCode.trim();
    if (!code) return;
    busy = true;
    try {
      if (factorDialog === "disable") {
        await api.deleteWith("/api/v1/account/totp", { code });
        toasts.warn(t("account.mfa.disabled"));
        recoveryCodes = [];
        await auth.load();
      } else {
        const result = await api.post<{ recovery_codes: string[] }>(
          "/api/v1/account/recovery-codes", { code });
        recoveryCodes = result.recovery_codes ?? [];
        toasts.ok(t("account.mfa.recovery_regenerated"));
      }
      factorDialogOpen = false;
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("account.mfa.code_rejected"));
    } finally {
      busy = false;
      factorCode = "";
    }
  }

  // A single sign-on account has neither a password nor a second factor of
  // its own here: both live at the identity provider.
  let localCredentials = $derived(auth.user?.local_credentials ?? true);
  let providerName = $derived(auth.user?.identity_provider_name || t("terms.identity_provider"));

  async function changePassword() {
    if (newPassword !== repeatPassword) {
      toasts.error(t("account.password.mismatch"));
      return;
    }

    busy = true;
    try {
      await api.post("/api/v1/account/password", {
        current_password: currentPassword, new_password: newPassword,
      });
      toasts.ok(t("account.password.changed"));
      currentPassword = ""; newPassword = ""; repeatPassword = "";
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("account.password.change_failed"));
    } finally {
      busy = false;
    }
  }

  const tabs = [
    { id: "appearance", label: t("account.section.display") },
    { id: "security", label: t("account.section.security") },
  ];

  let languageBusy = $state(false);
  let installationLanguage = $derived(isLanguage(auth.instance?.language) ? auth.instance.language : SOURCE_LANGUAGE);

  async function changeLanguage(event: Event & { currentTarget: HTMLSelectElement }) {
    const next = event.currentTarget.value;
    if (next !== "" && !isLanguage(next)) return;
    languageBusy = true;
    try {
      await auth.setAccountLanguage(next);
    } catch (caught) {
      toasts.error(caught instanceof Error ? caught.message : t("language.error.save_failed"));
    } finally {
      languageBusy = false;
    }
  }
</script>

<PageHeader title={t("nav.account")} subtitle={auth.user?.username} />

<div class="page-body">
  <Tabs {tabs} active={tab} onselect={(id) => (tab = id)} />

  {#if tab === "appearance"}
    <div class="card">
      <div class="setting-row">
        <div>
          <div class="setting-label">{t("account.display.language")}</div>
          <div class="setting-desc">{t("account.display.language_hint")}</div>
        </div>
        <select value={auth.user?.language ?? ""} disabled={languageBusy} onchange={changeLanguage}>
          <option value="">{t("language.installation_default", { language: t(`language.name.${installationLanguage}`) })}</option>
          {#each LANGUAGES as code (code)}
            <option value={code}>{t(`language.name.${code}`)}</option>
          {/each}
        </select>
      </div>
    </div>

    <p class="section-hint">{t("account.display.device_only")}</p>

    <div class="card">
      <div class="setting-row">
        <div>
          <div class="setting-label">{t("account.display.theme")}</div>
          <div class="setting-desc">{t("account.display.theme_hint")}</div>
        </div>
        <select value={preferences.current.theme}
                onchange={(event) => preferences.update({ theme: event.currentTarget.value as never })}>
          <option value="dark">{t("account.display.theme_dark")}</option>
          <option value="light">{t("account.display.theme_light")}</option>
          <option value="system">{t("account.display.theme_system")}</option>
        </select>
      </div>

      

      <div class="setting-row">
        <div>
          <div class="setting-label">{t("account.display.density")}</div>
          <div class="setting-desc">{t("account.display.density_hint")}</div>
        </div>
        <select value={preferences.current.density}
                onchange={(event) => preferences.update({ density: event.currentTarget.value as never })}>
          <option value="comfortable">{t("account.display.density_normal")}</option>
          <option value="compact">{t("account.display.density_compact")}</option>
        </select>
      </div>

      <div class="setting-row">
        <div>
          <div class="setting-label">{t("account.display.autorefresh")}</div>
          <div class="setting-desc">{t("account.display.autorefresh_hint")}</div>
        </div>
        <select value={String(preferences.current.refreshSeconds)}
                onchange={(event) => preferences.update({ refreshSeconds: Number(event.currentTarget.value) })}>
          <option value="0">{t("account.display.autorefresh_off")}</option>
          <option value="15">{t("account.display.autorefresh_15")}</option>
          <option value="30">{t("account.display.autorefresh_30")}</option>
          <option value="60">{t("account.display.autorefresh_60")}</option>
        </select>
      </div>
    </div>

  {:else}
    {#if !localCredentials}
      <section class="section">
        <div class="card">
          <p class="section-hint">{t("account.managed_by_provider", { provider: providerName })}</p>
        </div>
      </section>
    {:else}
    <section class="section">
      <div class="section-head"><h2>{t("account.password.change")}</h2></div>
      <div class="card">
        <Field label={t("account.password.current")}>
          <input type="password" bind:value={currentPassword} autocomplete="current-password" />
        </Field>
        <Field label={t("account.password.new_label")} hint={t("account.password.min_length")}>
          <input type="password" bind:value={newPassword} autocomplete="new-password" />
        </Field>
        <Field label={t("account.password.repeat_short")}>
          <input type="password" bind:value={repeatPassword} autocomplete="new-password" />
        </Field>
        <button type="button" class="btn primary" disabled={busy} onclick={changePassword}>{t("common.action.change")}</button>
      </div>
    </section>

    <section class="section">
      <div class="section-head"><h2>{t("account.mfa.title")}</h2></div>

      {#if auth.user?.totp_enabled}
        <div class="card">
          <div class="card-head">
            <strong>{t("common.state.active")}</strong>
            <StatusBadge label={t("account.mfa.configured")} tone="ok" />
          </div>
          <p class="section-hint">
            {t("account.mfa.configured_hint")}
          </p>
          <div class="row">
            <button type="button" class="btn secondary" disabled={busy} onclick={() => askFactorCode("recovery")}>{t("account.mfa.regenerate_recovery")}</button>
            <button type="button" class="btn danger" disabled={busy} onclick={() => askFactorCode("disable")}>
              {t("common.action.switch_off")}
            </button>
          </div>
        </div>
      {:else if totpSetup}
        <div class="card">
          <p class="section-hint">
            {t("account.mfa.setup_hint")}
          </p>
          <div class="field">
            <span class="field-label">{t("account.mfa.secret_manual")}</span>
            <div class="secret">{totpSetup.secret}</div>
          </div>

          <details class="panel">
            <summary>{t("account.mfa.uri_label")}</summary>
            <div class="panel-body">
              <div class="secret">{totpSetup.provisioning_uri}</div>
              <span class="hint">
                {t("account.mfa.uri_hint")}
              </span>
            </div>
          </details>
          <Field label={t("account.mfa.code_label")}>
            <input type="text" bind:value={totpCode} inputmode="numeric" maxlength="6" />
          </Field>
          <button type="button" class="btn primary" disabled={busy} onclick={confirmTotp}>
            {t("common.action.confirm")}
          </button>
        </div>
      {:else}
        <div class="card">
          <p class="section-hint">
            {t("account.mfa.recommendation")}
          </p>
          <button type="button" class="btn secondary" disabled={busy} onclick={beginTotp}>
            {t("common.action.set_up")}
          </button>
        </div>
      {/if}

      {#if recoveryCodes.length > 0}
        <div class="message warn space-above">
          {t("account.mfa.recovery_once")}
        </div>
        <div class="secret">{recoveryCodes.join("  ")}</div>
      {/if}
    </section>
    {/if}

    <section class="section">
      <div class="section-head">
        <h2>{t("terms.passkeys")}</h2>
        <button type="button" class="btn secondary small push-right"
                disabled={!passkeysAvailable || passkeyStatus?.available === false || Boolean(browserPasskeyProblem) || Boolean(passkeyOriginMismatch)}
                onclick={() => (addPasskeyOpen = true)}>
          {t("account.passkey.add")}
        </button>
      </div>
      <p class="section-hint">
        {t("account.passkey.explanation")}
      </p>

      {#if passkeyStatus?.available === false || !passkeysAvailable}
        <div class="message warn">
          <strong>{t("account.passkey.server_unavailable")}</strong>
          <div class="small">{passkeyStatus?.reason ?? t("account.passkey.init_failed")}</div>
        </div>
      {:else if browserPasskeyProblem}
        <div class="message warn">
          <strong>{t("account.passkey.cannot_create_here")}</strong>
          <div class="small">{browserPasskeyProblem}</div>
        </div>
      {:else if passkeyOriginMismatch}
        <div class="message warn">
          <strong>{t("account.passkey.origin_mismatch")}</strong>
          <div class="small">{passkeyOriginMismatch}</div>
          <div class="small">{t("account.passkey.domain_bound")}</div>
        </div>
      {/if}

      {#if passkeyStatus?.origin}
        <div class="detail-list compact passkey-diagnostics">
          <div><span>{t("account.passkey.expected_origin")}</span><strong class="mono">{passkeyStatus.origin}</strong></div>
          <div><span>{t("account.passkey.relying_party")}</span><strong class="mono">{passkeyStatus.rp_id ?? "—"}</strong></div>
        </div>
      {/if}

      {#if passkeys.length === 0}
        <p class="muted small">{t("account.passkey.none")}</p>
      {:else}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <SortHeader sort={passkeySort} key="name" label={t("common.field.name")} />
                <SortHeader sort={passkeySort} key="status" label={t("common.field.status")} />
                <SortHeader sort={passkeySort} key="created" label={t("common.field.created")} />
                <SortHeader sort={passkeySort} key="used" label={t("account.passkey.last_used")} />
                <th class="right"></th>
              </tr>
            </thead>
            <tbody>
              {#each passkeySort.apply(passkeys) as passkey (passkey.id)}
                <tr>
                  <td class="cell-primary">{passkey.name}</td>
                  <td>
                    <StatusBadge
                      label={passkey.clone_warning ? t("account.passkey.counter_warning") : t("common.state.active")}
                      tone={passkey.clone_warning ? "critical" : "ok"}
                    />
                  </td>
                  <td><TimeAgo value={passkey.created_at} /></td>
                  <td><TimeAgo value={passkey.last_used_at} /></td>
                  <td class="right">
                    <button type="button" class="btn danger small" onclick={() => { removingPasskey = passkey; removePasskeyOpen = true; }}>{t("common.action.remove")}</button>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>
  {/if}
</div>

<Modal bind:open={addPasskeyOpen} title={t("account.passkey.add")} confirmLabel={t("account.passkey.register")} {busy}
       onconfirm={addPasskey} oncancel={() => (addPasskeyOpen = false)}>
  <Field label={t("common.field.name")} hint={t("account.passkey.name_hint")}>
    <input type="text" bind:value={passkeyName} maxlength="64" placeholder={t("terms.passkey")} />
  </Field>
  <p class="section-hint">
    {t("account.passkey.browser_prompt_hint")}
  </p>
</Modal>

<Modal
  bind:open={factorDialogOpen}
  title={factorDialog === "disable" ? t("account.mfa.disable") : t("account.mfa.regenerate_recovery")}
  confirmLabel={factorDialog === "disable" ? t("common.action.switch_off") : t("common.action.generate")}
  {busy}
  onconfirm={submitFactorCode}
  oncancel={() => (factorDialogOpen = false)}
>
  <Field label={t("account.mfa.code_from_app")}>
    <!-- svelte-ignore a11y_autofocus -->
    <input type="text" bind:value={factorCode} inputmode="numeric" maxlength="6" autocomplete="one-time-code" autofocus />
  </Field>
  {#if factorDialog === "recovery"}
    <p class="section-hint">{t("account.mfa.codes_invalidated")}</p>
  {/if}
</Modal>

<ConfirmDialog
  bind:open={removePasskeyOpen}
  title={t("account.passkey.remove_title")}
  facts={removingPasskey ? [[t("common.field.name"), removingPasskey.name]] : []}
  warning={t("account.passkey.remove_warning")}
  confirmLabel={t("common.action.remove")}
  danger
  busy={removePasskeyBusy}
  onconfirm={() => void removePasskey()}
  oncancel={() => (removePasskeyOpen = false)}
/>
