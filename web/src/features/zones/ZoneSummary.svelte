<script lang="ts">
  import { t } from "$lib/i18n";
  import type { RRset, Zone } from "$lib/api/types";
  import HelpTip from "$lib/components/HelpTip.svelte";
  import { duration, parseSOA } from "./soa";

  interface Props {
    zone: Zone;
    records: RRset[];
    canManage?: boolean;
    oneditsoa?: () => void;
  }

  let { zone, records, canManage = false, oneditsoa }: Props = $props();
  let soa = $derived(parseSOA(records));
</script>

{#if soa}
  <section class="zone-summary" aria-label={t("zones.info.title")}>
    <div class="zone-summary-heading">
      <div class="zone-summary-title">{t("zones.info.title")}</div>
      {#if canManage && oneditsoa}
        <button type="button" class="btn ghost small" onclick={oneditsoa}>{t("soa.action.edit")}</button>
      {/if}
    </div>
    <dl class="zone-facts">
      <div class="zone-fact">
        <dt class="zone-fact-label">{t("terms.serial")}<HelpTip text={t("soa.info.serial")} /></dt>
        <dd class="mono">{soa.serial}</dd>
      </div>
      <div class="zone-fact">
        <dt class="zone-fact-label">{t("soa.info.primary")}<HelpTip text={t("soa.info.primary_hint")} /></dt>
        <dd>{soa.primary}</dd>
      </div>
      <div class="zone-fact">
        <dt class="zone-fact-label">{t("registration.contact.admin")}<HelpTip text={t("soa.info.rname_hint")} /></dt>
        <dd>{soa.mailbox}</dd>
      </div>
      <div class="zone-fact">
        <dt class="zone-fact-label">{t("terms.soa.ttl")}<HelpTip text={t("soa.info.ttl_hint")} /></dt>
        <dd>{duration(soa.ttl)}</dd>
      </div>
      <div class="zone-fact">
        <dt class="zone-fact-label">{t("terms.soa.refresh")}<HelpTip text={t("soa.info.refresh_hint")} /></dt>
        <dd>{duration(soa.refresh)}</dd>
      </div>
      <div class="zone-fact">
        <dt class="zone-fact-label">{t("terms.soa.retry")}<HelpTip text={t("soa.info.retry_hint")} /></dt>
        <dd>{duration(soa.retry)}</dd>
      </div>
      <div class="zone-fact">
        <dt class="zone-fact-label">{t("terms.soa.expire")}<HelpTip text={t("soa.info.expire_hint")} /></dt>
        <dd>{duration(soa.expire)}</dd>
      </div>
      <div class="zone-fact">
        <dt class="zone-fact-label">{t("terms.soa.negative_ttl")}<HelpTip text={t("soa.info.negative_ttl_hint")} /></dt>
        <dd>{duration(soa.negative_ttl)}</dd>
      </div>
    </dl>
    {#if zone.remote}
      <div class="zone-summary-note">{t("zones.info.remote_values")}</div>
    {/if}
  </section>
{/if}

<style>
  .zone-summary-heading { display: flex; align-items: center; justify-content: space-between; gap: .75rem; }
  .zone-summary-heading .btn { margin: .42rem .65rem .18rem 0; }
</style>
