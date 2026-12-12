<script lang="ts">
  import LanguageSwitch from "$lib/components/LanguageSwitch.svelte";
  import { t } from "$lib/i18n";
  import { api } from "$lib/api/client";
  import { router } from "$lib/navigation/router.svelte";
  import Field from "$lib/components/Field.svelte";

  let token = $state(typeof window === "undefined" ? "" : new URLSearchParams(window.location.search).get("token") ?? "");
  let password = $state("");
  let repeat = $state("");
  let busy = $state(false);
  let error = $state("");
  let changed = $state(false);

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    error = "";
    if (!token) {
      error = t("auth.reset.invalid_token");
      return;
    }
    if (password !== repeat) {
      error = t("auth.reset.mismatch");
      return;
    }
    busy = true;
    try {
      await api.post("/api/v1/auth/password-reset/complete", { token, password });
      changed = true;
      token = "";
      password = "";
      repeat = "";
    } catch (caught) {
      error = caught instanceof Error ? caught.message : t("auth.reset.failed");
    } finally {
      busy = false;
    }
  }
</script>

<div class="centered">
  <div class="auth-card">
    <div class="auth-head">
      <img class="auth-logo" src="/logo-192.png" alt={t("app.name")} width="56" height="56" />
      <h1 class="auth-title">{t("auth.reset.title")}</h1>
    </div>

    {#if changed}
      <p class="message ok">{t("auth.reset.done")}</p>
      <button type="button" class="btn primary block" onclick={() => router.go("/")}>{t("auth.reset.to_sign_in")}</button>
    {:else}
      <form onsubmit={submit}>
        <Field label={t("account.password.new")} hint={t("account.password.min_length")}>
          <input type="password" bind:value={password} autocomplete="new-password" minlength="12" required />
        </Field>
        <Field label={t("auth.reset.repeat")}>
          <input type="password" bind:value={repeat} autocomplete="new-password" minlength="12" required />
        </Field>
        {#if error}<p class="message error">{error}</p>{/if}
        <button type="submit" class="btn primary block" disabled={busy || !token}>{busy ? "…" : t("auth.reset.save")}</button>
      </form>
    {/if}
    <div class="auth-language"><LanguageSwitch /></div>
  </div>
</div>
