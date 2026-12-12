<script lang="ts">
  import { t } from "$lib/i18n";
  import { api } from "$lib/api/client";
  import { exactTime } from "$lib/formatting/date";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import { flagLabel, notices, statements, type PrivacyReportData } from "./privacy";

  let report = $state<PrivacyReportData | null>(null);
  let loading = $state(true);
  let failure = $state("");

  async function load() {
    loading = true;
    failure = "";
    try {
      report = (await api.get<{ report: PrivacyReportData }>("/api/v1/privacy/report")).report;
    } catch (error) {
      failure = error instanceof Error ? error.message : t("privacy.report.load_failed");
    } finally {
      loading = false;
    }
  }

  $effect(() => { void load(); });

  let noticeList = $derived(report ? notices(report) : []);
</script>

{#if loading}
  <LoadingState what={t("privacy.report.title")} rows={6} />
{:else if failure || !report}
  <p class="message critical">{failure || t("privacy.report.load_failed")}</p>
{:else}
  <section class="section" data-testid="privacy-report">
    <div class="section-head privacy-head">
      <h2>{t("privacy.report.title")}</h2>
      <a class="btn secondary" href="/api/v1/privacy/report.md" download data-testid="privacy-export">{t("privacy.report.export")}</a>
    </div>

    <div class="privacy-list">
      <article class="card" data-testid="privacy-head">
        <ul class="fact-list">
          <li><span class="fact-label">{t("privacy.head.application")}</span><span>{report.application}</span></li>
          <li><span class="fact-label">{t("privacy.head.kind")}</span><span>{t(`privacy.kind.${report.kind}`)}</span></li>
          <li><span class="fact-label">{t("privacy.head.version")}</span><span>{report.version}</span></li>
          <li><span class="fact-label">{t("privacy.head.installation")}</span><span>{report.installation}</span></li>
          <li><span class="fact-label">{t("privacy.head.created")}</span><span>{exactTime(report.created)}</span></li>
          <li><span class="fact-label">{t("privacy.head.scope")}</span><span>{report.scope}</span></li>
          <li><span class="fact-label">{t("privacy.head.schema")}</span><span class="mono">{report.schema}</span></li>
        </ul>
      </article>

      <article class="card privacy-notices" data-testid="privacy-notices">
        <h3>{t("privacy.notices.title")}</h3>
        {#if noticeList.length === 0}
          <p class="muted privacy-none">{t("privacy.none")}</p>
        {:else}
          <ul class="fact-list">
            {#each noticeList as notice (notice.flag)}
              <li data-testid="privacy-notice-{notice.flag}">
                <span class="fact-label">{flagLabel(notice.flag)}</span><span>{notice.names.join(", ")}</span>
              </li>
            {/each}
          </ul>
        {/if}
      </article>

      {#each report.categories as category (category.id)}
        <article class="card privacy-entry" data-testid="privacy-entry-{category.id}">
          <div class="privacy-title">
            <h3>{category.title}</h3>
            <span class="badge plain">{t(`privacy.type.${category.type}`)}</span>
            {#each category.flags as flag (flag)}
              <span class="badge plain" class:warn={flag !== "free_text" && flag !== "identifier"}>{flagLabel(flag)}</span>
            {/each}
            <span class="privacy-id mono">{category.id}</span>
          </div>
          <ul class="fact-list">
            {#each statements(category) as row (row.label)}
              <li><span class="fact-label">{row.label}</span><span>{row.value}</span></li>
            {/each}
            {#if category.note}
              <li><span class="fact-label">{t("privacy.label.note")}</span><span>{category.note}</span></li>
            {/if}
          </ul>
        </article>
      {/each}
    </div>
  </section>
{/if}

<style>
  .privacy-head { display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; }
  .privacy-list { display: grid; gap: 1rem; }
  .privacy-list h3 { margin: 0; font-size: 14px; }
  .privacy-list > article > h3 { margin-bottom: .7rem; }
  .privacy-title { display: flex; align-items: center; gap: .5rem; flex-wrap: wrap; margin-bottom: .7rem; }
  .privacy-id { margin-left: auto; font-size: 11px; color: var(--text-faint); }
  .privacy-none { margin: 0; }
  .privacy-list .fact-list { margin: 0; }
  .privacy-list .fact-label { min-width: 12rem; }
  .privacy-notices :global(.fact-label) { min-width: 19rem; }
</style>
