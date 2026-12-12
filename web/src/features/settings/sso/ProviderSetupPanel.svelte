<script lang="ts">
  import { t } from "$lib/i18n";
  import { setupGroups, type SsoConfig } from "./sso-admin";

  interface Props {
    config: SsoConfig;
    /** The provider still has the addresses of earlier versions registered. */
    legacy: boolean;
    oncopy: (value: string) => void;
    onswitch: () => void;
  }

  let { config, legacy, oncopy, onswitch }: Props = $props();

  let groups = $derived(setupGroups(config));
</script>

<section class="section" data-testid="sso-setup">
  <div class="section-head"><div><h2>{t("sso.setup.title")}</h2></div></div>
  <div class="card setup-card">
    {#if legacy}
      <div class="setup-legacy" data-testid="sso-legacy-addresses">
        <div>
          <div class="setup-legacy-title">{t("sso.setup.legacy_in_use")}</div>
          <div class="setup-row">
            <span class="setup-label">{t("sso.field.redirect_uri")}</span>
            <code class="setup-value" title={config.legacy_addresses.redirect}>{config.legacy_addresses.redirect}</code>
          </div>
          <div class="setup-row">
            <span class="setup-label">{t("sso.field.post_logout_redirect")}</span>
            <code class="setup-value" title={config.legacy_addresses.post_logout}>{config.legacy_addresses.post_logout}</code>
          </div>
        </div>
        <button type="button" class="btn secondary" onclick={onswitch} data-testid="sso-switch-addresses">{t("sso.setup.switch_action")}</button>
      </div>
    {/if}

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
              <span class="setup-state">{item.state}</span>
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
  .setup-legacy { display: flex; gap: 1rem; align-items: center; justify-content: space-between; flex-wrap: wrap; padding: .8rem 1rem; border: 1px solid color-mix(in srgb, var(--warn) 45%, transparent); border-radius: 8px; background: var(--warn-bg); }
  .setup-legacy > div { min-width: 0; flex: 1 1 22rem; display: grid; gap: .2rem; }
  .setup-legacy-title { font-weight: 600; font-size: 13px; }
  .setup-legacy .setup-row { grid-template-columns: 170px minmax(0, 1fr); min-height: 0; }
  @media (max-width: 760px) {
    .setup-row, .setup-legacy .setup-row { grid-template-columns: 1fr; gap: .15rem; }
    .setup-state { grid-column: auto; }
  }
</style>
