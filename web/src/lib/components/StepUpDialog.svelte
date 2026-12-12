<script lang="ts">
  import { t } from "$lib/i18n";
  import Modal from "./Modal.svelte";
  import Field from "./Field.svelte";
  import { auth } from "$lib/auth/auth.store.svelte";
  import { api, stepUp } from "$lib/api/client";
  import { stepUpWithPasskey } from "$features/account/passkeys";
  import { SSO_STEP_UP } from "$features/auth/sso";

  interface Props {
    open: boolean;
    /** Called after a successful confirmation. */
    onconfirmed: () => void;
  }

  let { open = $bindable(), onconfirmed }: Props = $props();

  let password = $state("");
  let code = $state("");
  let error = $state("");
  let busy = $state(false);

  // A single sign-on account has no password here. It confirms where it
  // signed in - or with a passkey.
  let viaProvider = $derived(auth.user?.identity_provider_stepup ?? false);
  let hasPassword = $derived(auth.user?.local_credentials ?? true);
  let providerName = $derived(auth.user?.identity_provider_name || t("terms.identity_provider"));
  let waiting = $state(false);
  let providerWindow: Window | null = null;
  let poll: number | undefined;

  function stopWaiting() {
    if (poll !== undefined) window.clearInterval(poll);
    poll = undefined;
    waiting = false;
    try { providerWindow?.close(); } catch { /* foreign window, no longer ours */ }
    providerWindow = null;
  }

  $effect(() => {
    if (open) { password = ""; code = ""; error = ""; }
    else stopWaiting();
  });

  // The renewed sign-in runs in its own window so the operation started here
  // stays. The two windows cannot talk to each other; this one therefore asks
  // whether the session has been confirmed meanwhile.
  function confirmWithProvider() {
    error = "";
    stopWaiting();
    providerWindow = window.open(SSO_STEP_UP, "zoneforge-confirm", "popup,width=520,height=720");
    if (!providerWindow) {
      error = t("stepup.error.window_blocked");
      return;
    }
    waiting = true;
    const started = Date.now();
    poll = window.setInterval(async () => {
      if (Date.now() - started > 5 * 60 * 1000) {
        stopWaiting();
        error = t("stepup.error.not_completed");
        return;
      }
      try {
        const status = await api.get<{ stepped_up: boolean }>("/api/v1/auth/step-up/status");
        if (status.stepped_up) {
          stopWaiting();
          open = false;
          onconfirmed();
        }
      } catch {
        // A single failure does not end the waiting.
      }
    }, 1500);
  }

  async function confirmWithPasskey() {
    error = "";
    busy = true;
    try {
      await stepUpWithPasskey();
      open = false;
      onconfirmed();
    } catch (caught) {
      error = caught instanceof Error ? caught.message : t("auth.passkey.not_accepted");
    } finally {
      busy = false;
    }
  }

  async function submit() {
    error = "";
    busy = true;

    try {
      await stepUp(password, code);
      open = false;
      onconfirmed();
    } catch (caught) {
      error = caught instanceof Error ? caught.message : t("stepup.error.rejected");
    } finally {
      busy = false;
    }
  }
</script>

<Modal
  size="s"
  bind:open
  title={t("stepup.title")}
  confirmLabel={hasPassword ? t("common.action.confirm") : undefined}
  {busy}
  onconfirm={hasPassword ? submit : undefined}
  oncancel={() => (open = false)}
>
  <p class="section-hint">
    {t("stepup.explanation")}
  </p>

  {#if viaProvider}
    <button type="button" class="btn {hasPassword ? 'secondary' : 'primary'} block" disabled={busy || waiting} onclick={confirmWithProvider}>
      {waiting ? t("stepup.waiting") : t("stepup.confirm_with_provider", { provider: providerName })}
    </button>
  {/if}

  {#if (auth.user?.passkey_count ?? 0) > 0}
    <button type="button" class="btn secondary block" disabled={busy} onclick={confirmWithPasskey}>
      {t("stepup.confirm_with_passkey")}
    </button>
  {/if}

  {#if hasPassword}
    {#if viaProvider || (auth.user?.passkey_count ?? 0) > 0}
      <p class="section-hint">{t("stepup.confirm_with_factors")}</p>
    {/if}

    <Field label={t("account.password.label")}>
      <!-- svelte-ignore a11y_autofocus -->
      <input type="password" bind:value={password} autocomplete="current-password" autofocus />
    </Field>

    {#if auth.user?.totp_enabled}
      <Field label={t("account.mfa.code_from_app")}>
        <input type="text" bind:value={code} inputmode="numeric" autocomplete="one-time-code" />
      </Field>
    {/if}
  {/if}

  {#if error}
    <p class="message error">{error}</p>
  {/if}
</Modal>
