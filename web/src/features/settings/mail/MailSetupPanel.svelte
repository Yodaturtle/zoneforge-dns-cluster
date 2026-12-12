<script lang="ts">
  import { t } from "$lib/i18n";
  import { setupGroups, type AccountType, type MailSettings, type Route } from "./mail-admin";

  interface Props {
    settings: MailSettings;
    form: { from: string; clientId: string; objectId: string; route: Route; accountType: AccountType };
    appName: string;
    oncopy: (value: string) => void;
  }

  let { settings, form, appName, oncopy }: Props = $props();

  let groups = $derived(setupGroups(settings, form, appName));
</script>

<section class="section" data-testid="mail-setup">
  <div class="section-head"><div><h2>{t("mail.setup.title")}</h2></div></div>
  <div class="card setup-card">
    {#each groups as group (group.title)}
      <div class="setup-group">
        <div class="setting-label">{group.title}</div>
        {#each group.items as item (item.label)}
          <div class="setup-row">
            <span class="setup-label">{item.label}</span>
            {#if item.value !== undefined}
              <code class="setup-value" title={item.value}>{item.value}</code>
              <button type="button" class="btn ghost small" onclick={() => oncopy(item.value ?? "")}>{t("common.action.copy")}</button>
            {:else}
              <span class="setup-state">{item.text}</span>
            {/if}
          </div>
        {/each}
      </div>
    {/each}
  </div>
</section>

<style>
  .setup-card { display: grid; gap: 1.1rem; }
  .setup-group { display: grid; gap: .35rem; }
  .setup-row { display: grid; grid-template-columns: 260px minmax(0, 1fr) auto; gap: .75rem; align-items: center; font-size: 12.5px; min-height: 1.9rem; }
  .setup-label { color: var(--text-muted); }
  .setup-value { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .setup-state { grid-column: 2 / -1; }
  @media (max-width: 760px) {
    .setup-row { grid-template-columns: 1fr; gap: .15rem; }
    .setup-state { grid-column: auto; }
  }
</style>
