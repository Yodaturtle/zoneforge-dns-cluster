<script lang="ts">
  import { t } from "$lib/i18n";
  import { auth } from "$lib/auth/auth.store.svelte";
  import { ssoErrorMessage } from "./sso";

  // This window was opened for a confirmation. The waiting window asks for
  // the result itself; here it only remains to report and close.
  const params = new URLSearchParams(window.location.search);
  const errorCode = params.get("sso_error") ?? "";
  // A test sign-in from the settings: the result is shown there.
  const trial = params.get("test") === "1";
  const provider = auth.instance?.sso?.provider_name ?? "";

  $effect(() => {
    if (errorCode) return;
    const timer = window.setTimeout(() => window.close(), 800);
    return () => window.clearTimeout(timer);
  });
</script>

<div class="centered">
  <div class="auth-card">
    <div class="auth-head">
      <img class="auth-logo" src="/logo-192.png" alt={t("app.name")} width="56" height="56" />
      <h1 class="auth-title">{trial ? t("sso.test.done") : errorCode ? t("sso.confirm.not_confirmed") : t("sso.confirm.confirmed")}</h1>
    </div>

    {#if errorCode}
      <p class="message error">{ssoErrorMessage(errorCode, provider)}</p>
    {:else}
      <p class="message ok">{t("sso.confirm.window_closable")}</p>
    {/if}

    <button type="button" class="btn secondary block" onclick={() => window.close()}>{t("common.action.close")}</button>
  </div>
</div>
