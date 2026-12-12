<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { t } from "$lib/i18n";
  import type { Zone } from "$lib/api/types";
  import { download } from "$lib/api/client";
  import { toasts } from "$lib/stores/toasts.store.svelte";

  import TimeAgo from "$lib/components/TimeAgo.svelte";
  import EmptyState from "$lib/components/EmptyState.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import { listSnapshots, takeSnapshot, type Snapshot } from "./zones.api";

  interface Props { zone: Zone; }
  let { zone }: Props = $props();

  let snapshots = $state<Snapshot[]>([]);
  const snapshotSort = new TableSort<Snapshot>({
    time: (snapshot) => snapshot.created_at,
    serial: (snapshot) => snapshot.serial,
    rrsets: (snapshot) => snapshot.rrset_count,
    source: (snapshot) => snapshot.source_node,
  }, "time", ["time", "serial"]);
  let loading = $state(true);
  let busy = $state(false);

  async function load() {
    loading = true;
    try {
      snapshots = await listSnapshots(zone.id);
    } finally {
      loading = false;
    }
  }

  $effect(() => { void zone.id; void load(); });

  async function snapshot() {
    busy = true;
    try {
      const result = await takeSnapshot(zone.id);
      toasts.ok(t("snapshots.message.saved", { serial: result.snapshot.serial }));
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("snapshots.error.save_failed"));
    } finally {
      busy = false;
    }
  }
</script>

<p class="section-hint">
  {t("snapshots.explanation")}
</p>

{#if zone.can_manage}
  <div class="row no-space-above">
    <button type="button" class="btn secondary" disabled={busy} onclick={snapshot}>
      {t("snapshots.action.save_now")}
    </button>
    <button type="button" class="btn secondary" onclick={() => download(`/api/v1/zones/${zone.id}/export`)}>
      {t("snapshots.action.export_current")}
    </button>
  </div>
{/if}

{#if loading}
  <LoadingState what={t("snapshots.title")} rows={3} />
{:else if snapshots.length === 0}
  <EmptyState
    title={t("snapshots.empty")}
    description={t("snapshots.empty_hint")}
  />
{:else}
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <SortHeader sort={snapshotSort} key="time" label={t("common.field.time")} />
          <SortHeader sort={snapshotSort} key="serial" label={t("terms.serial")} />
          <SortHeader sort={snapshotSort} key="rrsets" label={t("terms.rrsets")} />
          <SortHeader sort={snapshotSort} key="source" label={t("common.field.source")} />
          <th class="right"></th>
        </tr>
      </thead>
      <tbody>
        {#each snapshotSort.apply(snapshots) as snapshot (snapshot.id)}
          <tr>
            <td><TimeAgo value={snapshot.created_at} /></td>
            <td class="mono">{snapshot.serial}</td>
            <td>{snapshot.rrset_count}</td>
            <td class="cell-sub">{snapshot.source_node}</td>
            <td class="right">
              <button type="button" class="btn secondary small"
                      onclick={() => download(`/api/v1/zones/${zone.id}/snapshots/${snapshot.id}`)}>
                {t("common.action.download")}
              </button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}
