<script lang="ts">
  import { t } from "$lib/i18n";
  import type { RRset } from "$lib/api/types";
  import Modal from "$lib/components/Modal.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import { updateSOA } from "./zones.api";
  import { denicSOAWarnings, parseSOA, RECOMMENDED_SOA, type SOASettings } from "./soa";

  interface Props {
    open: boolean;
    zoneId: string;
    zoneName: string;
    records: RRset[];
    onsaved: () => void;
  }

  let { open = $bindable(), zoneId, zoneName, records, onsaved }: Props = $props();

  let ttl = $state(RECOMMENDED_SOA.ttl);
  let refresh = $state(RECOMMENDED_SOA.refresh);
  let retry = $state(RECOMMENDED_SOA.retry);
  let expire = $state(RECOMMENDED_SOA.expire);
  let negativeTTL = $state(RECOMMENDED_SOA.negative_ttl);
  let busy = $state(false);

  let current = $derived(parseSOA(records));
  let values: SOASettings = $derived({
    ttl: Number(ttl),
    refresh: Number(refresh),
    retry: Number(retry),
    expire: Number(expire),
    negative_ttl: Number(negativeTTL),
  });
  let valid = $derived(Object.values(values).every((value) => Number.isInteger(value) && value > 0));
  let denicWarnings = $derived(denicSOAWarnings(zoneName, values));

  $effect(() => {
    if (!open) return;
    const soa = parseSOA(records);
    if (!soa) return;
    ttl = soa.ttl;
    refresh = soa.refresh;
    retry = soa.retry;
    expire = soa.expire;
    negativeTTL = soa.negative_ttl;
  });

  function useRecommended() {
    ttl = RECOMMENDED_SOA.ttl;
    refresh = RECOMMENDED_SOA.refresh;
    retry = RECOMMENDED_SOA.retry;
    expire = RECOMMENDED_SOA.expire;
    negativeTTL = RECOMMENDED_SOA.negative_ttl;
  }

  async function save() {
    if (!valid || busy) return;
    busy = true;
    try {
      await updateSOA(zoneId, values);
      toasts.ok(t("soa.message.saved"));
      open = false;
      onsaved();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("soa.error.save_failed"));
    } finally {
      busy = false;
    }
  }
</script>

<Modal
  title={t("soa.edit.title")}
  bind:open
  confirmLabel={t("common.action.save")}
  busy={busy || !valid}
  busyLabel={busy ? t("common.state.saving") : t("common.action.save")}
  onconfirm={() => void save()}
  oncancel={() => (open = false)}
>
  {#if current}
    <div class="soa-identity">
      <div><span>{t("terms.primary")}</span><strong>{current.primary}</strong></div>
      <div><span>{t("registration.contact.admin")}</span><strong>{current.mailbox}</strong></div>
      <div><span>{t("terms.serial")}</span><strong class="mono">{current.serial}</strong></div>
    </div>
  {/if}

  <p class="hint soa-hint">
    {t("soa.edit.hint")}
  </p>

  <div class="soa-grid">
    <label class="field">
      <span class="field-label">{t("terms.soa.ttl")}</span>
      <input type="number" min="1" step="1" bind:value={ttl} />
      <span class="hint">{t("soa.hint.ttl")}</span>
    </label>

    <label class="field">
      <span class="field-label">{t("terms.soa.refresh")}</span>
      <input type="number" min="1" step="1" bind:value={refresh} />
      <span class="hint">{t("soa.hint.refresh")}</span>
    </label>

    <label class="field">
      <span class="field-label">{t("terms.soa.retry")}</span>
      <input type="number" min="1" step="1" bind:value={retry} />
      <span class="hint">{t("soa.hint.retry")}</span>
    </label>

    <label class="field">
      <span class="field-label">{t("terms.soa.expire")}</span>
      <input type="number" min="1" step="1" bind:value={expire} />
      <span class="hint">{t("soa.hint.expire")}</span>
    </label>

    <label class="field">
      <span class="field-label">{t("terms.soa.negative_ttl")}</span>
      <input type="number" min="1" step="1" bind:value={negativeTTL} />
      <span class="hint">{t("soa.hint.negative_ttl")}</span>
    </label>
  </div>

  <div class="row soa-recommended">
    <button type="button" class="btn secondary small" onclick={useRecommended}>{t("soa.action.use_recommended")}</button>
    <span class="hint">{t("soa.recommended_values")}</span>
  </div>

  {#if denicWarnings.length > 0}
    <div class="message warn soa-warning">
      <strong>{t("soa.denic.title")}</strong>
      {#each denicWarnings as warning}
        <div class="small">{warning}</div>
      {/each}
    </div>
  {:else if zoneName.toLowerCase().replace(/\.$/, "").endsWith(".de")}
    <div class="message ok soa-warning">
      <strong>{t("soa.denic.ok")}</strong>
    </div>
  {/if}
</Modal>

<style>
  .soa-identity { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: .7rem; margin-bottom: .9rem; }
  .soa-identity > div { min-width: 0; padding: .65rem .75rem; border: 1px solid var(--border); border-radius: var(--radius-sm); background: var(--surface-sunken); }
  .soa-identity span { display: block; color: var(--text-muted); font-size: .76rem; margin-bottom: .18rem; }
  .soa-identity strong { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .soa-hint { margin: 0 0 1rem; }
  .soa-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .9rem 1rem; }
  .soa-grid .field:last-child { grid-column: 1 / -1; }
  .soa-recommended { align-items: center; margin-top: 1rem; gap: .7rem; flex-wrap: wrap; }
  .soa-warning { margin-top: 1rem; }
  @media (max-width: 720px) {
    .soa-identity, .soa-grid { grid-template-columns: 1fr; }
    .soa-grid .field:last-child { grid-column: auto; }
  }
</style>
