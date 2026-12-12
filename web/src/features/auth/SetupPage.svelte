<script lang="ts">
  import { language, t } from "$lib/i18n";
  import LanguageSwitch from "$lib/components/LanguageSwitch.svelte";
  import { api } from "$lib/api/client";
  import { auth } from "$lib/auth/auth.store.svelte";
  import Field from "$lib/components/Field.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";

  let instanceName = $state(auth.instance?.instance_name ?? t("app.name"));
  let username = $state("");
  let displayName = $state("");
  let password = $state("");
  let repeat = $state("");
  let error = $state("");
  let busy = $state(false);

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    error = "";

    if (password !== repeat) {
      error = t("account.password.mismatch");
      return;
    }

    busy = true;
    try {
      await api.post("/api/v1/setup", {
        instance_name: instanceName,
        username,
        display_name: displayName,
        password,
        language: language(),
      });

      toasts.ok(t("setup.done"));
      await auth.load();
    } catch (caught) {
      error = caught instanceof Error ? caught.message : t("account.error.setup_failed");
    } finally {
      busy = false;
    }
  }
</script>

<div class="centered">
  <div class="auth-card wide">
    <div class="auth-head">
      <img class="auth-logo" src="/logo-192.png" alt={t("app.name")} width="56" height="56" />
      <h1 class="auth-title">{t("setup.title")}</h1>
      <p class="auth-sub">{t("setup.no_account")}</p>
    </div>

    <form onsubmit={submit}>
      <Field label={t("settings.language.label")}>
        <LanguageSwitch />
      </Field>

      <Field label={t("setup.instance_name")}>
        <input type="text" bind:value={instanceName} required maxlength="80" />
      </Field>

      <Field label={t("users.field.username")}>
        <input type="text" bind:value={username} required minlength="2" maxlength="64" autocomplete="username" />
      </Field>

      <Field label={t("users.field.display_name")} optional>
        <input type="text" bind:value={displayName} maxlength="80" />
      </Field>

      <Field label={t("account.password.label")} hint={t("account.password.min_length")}>
        <input type="password" bind:value={password} required minlength="12" autocomplete="new-password" />
      </Field>

      <Field label={t("setup.password_repeat")}>
        <input type="password" bind:value={repeat} required minlength="12" autocomplete="new-password" />
      </Field>

      {#if error}
        <p class="message error">{error}</p>
      {/if}

      <button type="submit" class="btn primary block" disabled={busy}>
        {busy ? "…" : t("setup.submit")}
      </button>
    </form>
    {#if auth.instance?.version}
      <p class="auth-version">{t("app.name_version", { version: auth.instance.version })}</p>
    {/if}
  </div>
</div>
