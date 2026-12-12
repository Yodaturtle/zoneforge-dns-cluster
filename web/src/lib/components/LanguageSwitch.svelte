<script lang="ts">
  import { LANGUAGES, isLanguage, language, t } from "$lib/i18n";
  import { auth } from "$lib/auth/auth.store.svelte";

  // Language of the sign-in pages in this browser. Each language is listed
  // under its own name, so it can be found whatever is shown right now.
  function choose(event: Event & { currentTarget: HTMLSelectElement }) {
    const next = event.currentTarget.value;
    if (isLanguage(next) && next !== language()) auth.chooseLanguage(next);
  }
</script>

<select class="language-switch" aria-label={t("language.label")} value={language()} onchange={choose}>
  {#each LANGUAGES as code (code)}
    <option value={code}>{t(`language.name.${code}`)}</option>
  {/each}
</select>
