<script lang="ts">
  import { t } from "$lib/i18n";
  import type { Zone } from "$lib/api/types";
  import { toasts } from "$lib/stores/toasts.store.svelte";

  import StatusBadge from "$lib/components/StatusBadge.svelte";
  import TimeAgo from "$lib/components/TimeAgo.svelte";
  import ConfirmDialog from "$lib/components/ConfirmDialog.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";

  import { dnssecStatus } from "$lib/formatting/status";
  import {
    cancelRollover, completeRollover, disableDnssec, enableDnssec, getDnssec,
    getRollover, markDsSubmitted, startRollover,
    type DNSSECView, type Rollover,
  } from "./zones.api";

  interface Props {
    zone: Zone;
    onchanged: () => void;
  }

  let { zone, onchanged }: Props = $props();

  let view = $state<DNSSECView | null>(null);
  let rollover = $state<Rollover | null>(null);
  let nextAction = $state("");
  let loading = $state(true);
  let busy = $state(false);
  let disableOpen = $state(false);
  let rolloverOpen = $state(false);

  async function load() {
    loading = true;
    try {
      view = await getDnssec(zone.id);
      const result = await getRollover(zone.id);
      rollover = result.rollover;
      nextAction = result.next_action ?? "";
    } catch {
      view = null;
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void zone.id;
    void load();
  });

  let status = $derived(dnssecStatus(zone.dnssec_state));

  // The stages of a key rollover. It cannot happen in one step, because the
  // parent zone and the resolver caches have to catch up.
  const ROLLOVER_STEPS: Record<string, string> = {
    published: t("dnssec.rollover.stage.published"),
    waiting_ds: t("dnssec.rollover.stage.waiting_ds"),
    waiting_ttl: t("dnssec.rollover.stage.waiting_caches"),
    retire_ready: t("dnssec.rollover.stage.removable"),
  };

  async function run(action: () => Promise<unknown>, message: string) {
    busy = true;
    try {
      await action();
      toasts.ok(message);
      await load();
      onchanged();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("common.error.action_failed"));
    } finally {
      busy = false;
    }
  }
</script>

{#if loading}
  <LoadingState what={t("terms.dnssec")} rows={3} />
{:else}
  <div class="card">
    <div class="card-head">
      <strong>{t("common.field.status")}</strong>
      <StatusBadge label={status.label} tone={status.tone} />
    </div>

    {#if status.detail}
      <p class="muted small">{status.detail}</p>
    {/if}

    {#if zone.dnssec_state === "unsigned"}
      <p class="section-hint">
        {t("dnssec.explanation")}
      </p>
      {#if zone.can_manage}
        <button type="button" class="btn primary" disabled={busy}
                onclick={() => run(() => enableDnssec(zone.id), t("dnssec.message.signed"))}>
          {t("dnssec.action.enable")}
        </button>
      {/if}

    {:else}
      {#if view?.ds_records?.length}
        <div class="field">
          <span class="field-label">{t("dnssec.ds.title")}</span>
          {#each view.ds_records as record (record)}
            <div class="secret">{record}</div>
          {/each}
          <span class="hint">
            {t("dnssec.ds.hint")}
          </span>
        </div>
      {/if}

      {#if view?.parent_ds?.length}
        <div class="field">
          <span class="field-label">{t("dnssec.ds.published")}</span>
          {#each view.parent_ds as record (record)}
            <div class="secret">{record}</div>
          {/each}
        </div>
      {/if}

      {#if zone.can_manage}
        <div class="row">
          {#if !rollover}
            <button type="button" class="btn secondary" onclick={() => (rolloverOpen = true)}>
              {t("dnssec.action.rollover")}
            </button>
          {/if}
          <button type="button" class="btn danger" onclick={() => (disableOpen = true)}>
            {t("dnssec.action.disable")}
          </button>
        </div>
      {/if}
    {/if}
  </div>

  {#if rollover}
    <div class="card space-above">
      <div class="card-head">
        <strong>{t("dnssec.rollover.running")}</strong>
        <StatusBadge label={ROLLOVER_STEPS[rollover.state] ?? rollover.state} tone="warn" />
      </div>

      <p class="muted small">{rollover.message}</p>
      {#if nextAction}
        <p class="hint">{nextAction}</p>
      {/if}

      {#if rollover.new_key_ds}
        <div class="field">
          <span class="field-label">{t("dnssec.rollover.new_ds")}</span>
          <div class="secret">{rollover.new_key_ds}</div>
        </div>
      {/if}

      <p class="muted small">
        {t("dnssec.rollover.in_step_since")} <TimeAgo value={rollover.entered_state_at} />
      </p>

      {#if zone.can_manage}
        <div class="row">
          {#if rollover.state === "published"}
            <button type="button" class="btn primary" disabled={busy}
                    onclick={() => run(() => markDsSubmitted(zone.id), t("dnssec.message.noted"))}>
              {t("dnssec.action.ds_published")}
            </button>
            <button type="button" class="btn danger" disabled={busy}
                    onclick={() => run(() => cancelRollover(zone.id), t("dnssec.message.cancelled"))}>
              {t("common.action.cancel")}
            </button>
          {:else if rollover.state === "retire_ready"}
            <button type="button" class="btn primary" disabled={busy}
                    onclick={() => run(() => completeRollover(zone.id, false), t("dnssec.message.completed"))}>
              {t("dnssec.rollover.remove_old")}
            </button>
          {:else}
            <button type="button" class="btn secondary" disabled={busy} onclick={() => void load()}>
              {t("dnssec.action.recheck")}
            </button>
          {/if}
        </div>
      {/if}
    </div>
  {/if}
{/if}

<ConfirmDialog
  bind:open={disableOpen}
  title={t("dnssec.action.disable")}
  danger
  {busy}
  confirmLabel={t("common.action.switch_off")}
  facts={[
    [t("common.state.will_be_removed"), t("dnssec.disable.removes_keys")],
    [t("common.field.consequence"), t("dnssec.disable.fact_consequence")],
  ]}
  warning={t("dnssec.disable.warning")}
  onconfirm={() => { disableOpen = false; void run(() => disableDnssec(zone.id, true), t("dnssec.message.disabled")); }}
  oncancel={() => (disableOpen = false)}
/>

<ConfirmDialog
  bind:open={rolloverOpen}
  title={t("dnssec.rollover.start_title")}
  {busy}
  confirmLabel={t("dnssec.rollover.start")}
  facts={[
    [t("dnssec.rollover.now"), t("dnssec.rollover.now_detail")],
    [t("dnssec.rollover.overlap"), t("dnssec.rollover.overlap_detail")],
    [t("common.field.after"), t("dnssec.rollover.after_publish_ds")],
    [t("dnssec.rollover.last"), t("dnssec.rollover.last_detail")],
  ]}
  onconfirm={() => { rolloverOpen = false; void run(() => startRollover(zone.id), t("dnssec.message.rollover_started")); }}
  oncancel={() => (rolloverOpen = false)}
>
  <p class="section-hint">
    {t("dnssec.rollover.explanation")}
  </p>
</ConfirmDialog>
