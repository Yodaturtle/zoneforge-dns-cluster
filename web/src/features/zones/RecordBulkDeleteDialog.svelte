<script lang="ts">
  import { t } from "$lib/i18n";
  import { failedSummary } from "$lib/formatting/failures";
  import ConfirmDialog from "$lib/components/ConfirmDialog.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import type { RecordBulkTarget } from "./record-bulk";
  import { deleteRecord } from "./zones.api";

  interface Props {
    open: boolean;
    targets: RecordBulkTarget[];
    oncompleted: () => void;
  }

  let { open = $bindable(), targets, oncompleted }: Props = $props();

  let busy = $state(false);
  let processed = $state(0);

  let zoneCount = $derived(new Set(targets.map((target) => target.zoneId)).size);

  async function removeSelected() {
    if (busy || targets.length === 0) return;

    busy = true;
    processed = 0;
    let succeeded = 0;
    const failed: string[] = [];

    for (const target of targets) {
      try {
        await deleteRecord(target.zoneId, target.name, target.type);
        succeeded++;
      } catch (caught) {
        failed.push(`${target.zoneName}: ${target.name} ${target.type} – ${caught instanceof Error ? caught.message : t("common.state.failed_lower")}`);
      } finally {
        processed++;
      }
    }

    busy = false;
    open = false;
    oncompleted();

    if (failed.length === 0) {
      toasts.ok(t("records.bulk.deleted", { count: succeeded }));
      return;
    }

    toasts.warn(
      t("records.bulk.deleted_partial", { done: succeeded, total: targets.length, failed: failedSummary(failed) }),
    );
  }
</script>

<ConfirmDialog
  bind:open
  title={t("records.bulk.delete_count", { count: targets.length })}
  danger
  {busy}
  confirmLabel={targets.length === 1 ? t("records.action.delete") : t("records.bulk.delete_title")}
  facts={[
    [t("records.bulk.selection"), `${targets.length} ${targets.length === 1 ? t("terms.rrset") : t("terms.rrsets")}`],
    [t("records.bulk.affected_zones"), String(zoneCount)],
  ]}
  warning={t("records.bulk.delete_warning")}
  onconfirm={() => { void removeSelected(); }}
  oncancel={() => { if (!busy) open = false; }}
>
  {#if busy}
    <div class="message info">{t("records.bulk.delete_progress", { done: processed, total: targets.length })}</div>
  {/if}
</ConfirmDialog>
