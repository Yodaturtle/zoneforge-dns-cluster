<script lang="ts">
  import { t } from "$lib/i18n";
  import { failedSummary } from "$lib/formatting/failures";
  import Modal from "$lib/components/Modal.svelte";
  import Field from "$lib/components/Field.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import type { RecordTypeInfo } from "$lib/api/types";
  import type { RecordBulkTarget } from "./record-bulk";
  import { recordEditorConfig, saveRecord } from "./zones.api";

  interface Props {
    open: boolean;
    targets: RecordBulkTarget[];
    oncompleted: () => void;
  }

  let { open = $bindable(), targets, oncompleted }: Props = $props();

  let types = $state<RecordTypeInfo[]>([]);
  let busy = $state(false);
  let error = $state("");
  let processed = $state(0);

  let changeTTL = $state(false);
  let ttl = $state(300);
  let changeName = $state(false);
  let name = $state("");
  let changeType = $state(false);
  let type = $state("A");
  let changeValue = $state(false);
  let valueText = $state("");

  let commonType = $derived.by(() => {
    const unique = [...new Set(targets.map((entry) => entry.type.toUpperCase()))];
    return unique.length === 1 ? unique[0] : "";
  });
  let sameType = $derived(commonType !== "");
  let selectedTypeInfo = $derived(types.find((entry) => entry.name === type));

  $effect(() => {
    if (types.length !== 0) return;
    void recordEditorConfig().then((config) => (types = config.types));
  });

  $effect(() => {
    if (!open || targets.length === 0) return;
    const current = targets;
    const first = current[0];
    const sameTTL = current.every((entry) => entry.ttl === first.ttl);
    const sameName = current.every((entry) => entry.name === first.name);
    const sameContents = current.every((entry) => JSON.stringify(entry.contents) === JSON.stringify(first.contents));

    changeTTL = false;
    ttl = sameTTL ? first.ttl : 300;
    changeName = false;
    name = sameName ? first.name : "";
    changeType = false;
    type = commonType || first.type;
    changeValue = false;
    valueText = sameContents ? first.contents.join("\n") : "";
    error = "";
    processed = 0;
  });

  function requestedChanges(): boolean {
    return changeTTL || changeName || changeType || changeValue;
  }

  function parsedContents(target: RecordBulkTarget): string[] {
    if (!changeValue) return [...target.contents];
    return valueText
      .split(/\r?\n/)
      .map((entry) => entry.trim())
      .filter((entry) => entry !== "");
  }

  async function apply() {
    if (targets.length === 0 || busy) return;
    if (!requestedChanges()) {
      error = t("records.bulk.no_change_selected");
      return;
    }
    if ((changeName || changeType || changeValue) && !sameType) {
      error = t("records.bulk.same_type_required");
      return;
    }
    if (changeName && name.trim() === "") {
      error = t("records.bulk.name_required");
      return;
    }
    if (changeType && type.trim() === "") {
      error = t("records.bulk.type_required");
      return;
    }
    if (changeTTL && (!Number.isFinite(Number(ttl)) || Number(ttl) < 1)) {
      error = t("records.bulk.ttl_invalid");
      return;
    }
    if (changeValue && parsedContents(targets[0]).length === 0) {
      error = t("records.bulk.value_required");
      return;
    }

    if (changeName || changeType) {
      const identities = new Set<string>();
      for (const target of targets) {
        const nextName = changeName ? name.trim() : target.name;
        const nextType = changeType ? type.trim().toUpperCase() : target.type;
        const identity = `${target.zoneId}\u0000${nextName.toLowerCase()}\u0000${nextType}`;
        if (identities.has(identity)) {
          error = t("records.bulk.would_merge");
          return;
        }
        identities.add(identity);
      }
    }

    busy = true;
    processed = 0;
    error = "";
    let succeeded = 0;
    const failed: string[] = [];

    for (const target of targets) {
      try {
        await saveRecord(target.zoneId, {
          name: changeName ? name.trim() : target.name,
          type: changeType ? type.trim().toUpperCase() : target.type,
          ttl: changeTTL ? Number(ttl) : target.ttl,
          contents: parsedContents(target),
          original_name: target.name,
          original_type: target.type,
        });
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
      toasts.ok(t("records.bulk.changed", { count: succeeded }));
    } else {
      toasts.warn(t("records.bulk.changed_partial", { done: succeeded, total: targets.length, failed: failedSummary(failed) }));
    }
  }
</script>

<Modal
  bind:open
  title={t("records.bulk.edit_count", { count: targets.length })}
  wide
  busy={busy}
  confirmLabel={t("common.action.apply_changes")}
  onconfirm={apply}
  oncancel={() => (open = false)}
>
  <div class="message warn">
    {t("records.bulk.edit_hint")}
  </div>

  <div class="bulk-edit-grid">
    <label class="bulk-option">
      <span><input type="checkbox" bind:checked={changeTTL} /> {t("records.bulk.change_ttl")}</span>
      <input type="number" min="1" bind:value={ttl} disabled={!changeTTL} />
    </label>

    <label class="bulk-option" class:option-disabled={!sameType}>
      <span><input type="checkbox" bind:checked={changeName} disabled={!sameType} /> {t("records.bulk.change_name")}</span>
      <input type="text" bind:value={name} disabled={!sameType || !changeName} placeholder={t("records.bulk.name_placeholder")} />
    </label>

    <label class="bulk-option" class:option-disabled={!sameType}>
      <span><input type="checkbox" bind:checked={changeType} disabled={!sameType} /> {t("records.bulk.change_type")}</span>
      <select bind:value={type} disabled={!sameType || !changeType}>
        {#each types as entry (entry.name)}
          <option value={entry.name}>{entry.name} — {entry.label}</option>
        {/each}
        {#if types.length === 0}<option value={type}>{type}</option>{/if}
      </select>
    </label>
  </div>

  <Field
    label={t("records.bulk.overwrite_values")}
    hint={sameType
      ? (selectedTypeInfo?.hint ? t("records.bulk.values_hint_typed", { hint: selectedTypeInfo.hint }) : t("records.bulk.values_hint"))
      : t("records.bulk.types_differ")}
  >
    <label class="bulk-value-toggle">
      <input type="checkbox" bind:checked={changeValue} disabled={!sameType} />
      {t("records.bulk.common_value")}
    </label>
    <textarea rows="5" bind:value={valueText} disabled={!sameType || !changeValue} placeholder={t("records.bulk.one_value_per_line")}></textarea>
  </Field>

  {#if busy}
    <div class="message info">{t("records.bulk.apply_progress", { done: processed, total: targets.length })}</div>
  {/if}
  {#if error}<div class="message error">{error}</div>{/if}
</Modal>

<style>
  .bulk-edit-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: .85rem;
  }
  .bulk-option {
    display: grid;
    gap: .45rem;
    padding: .8rem;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface-sunken);
  }
  .bulk-option > span { display: flex; align-items: center; gap: .5rem; font-weight: 600; }
  .option-disabled { opacity: .58; }
  .bulk-value-toggle { display: flex; align-items: center; gap: .5rem; margin-bottom: .55rem; }
  textarea { resize: vertical; min-height: 7rem; }
  @media (max-width: 820px) {
    .bulk-edit-grid { grid-template-columns: 1fr; }
  }
</style>
