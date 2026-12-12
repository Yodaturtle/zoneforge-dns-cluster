<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import SearchField from "$lib/components/SearchField.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { t } from "$lib/i18n";
  import type {
    RecordSetTemplate,
    RecordSetTemplateItem,
    RecordTypeInfo,
    RecordValueTemplate,
  } from "$lib/api/types";
  import { auth } from "$lib/auth/auth.store.svelte";
  import PageHeader from "$lib/components/PageHeader.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import EmptyState from "$lib/components/EmptyState.svelte";
  import Modal from "$lib/components/Modal.svelte";
  import Field from "$lib/components/Field.svelte";
  import ConfirmDialog from "$lib/components/ConfirmDialog.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import ZoneSectionTabs from "./ZoneSectionTabs.svelte";
  import { listRecordTypes } from "./zones.api";
  import {
    createRecordSetTemplate,
    createRecordValueTemplate,
    deleteRecordSetTemplate,
    deleteRecordValueTemplate,
    listTemplates,
    updateRecordSetTemplate,
    updateRecordValueTemplate,
  } from "./templates.api";

  interface EditableSetItem {
    name: string;
    type: string;
    ttl: number;
    values: string;
  }

  interface DeleteTarget {
    kind: "value" | "set";
    id: string;
    name: string;
  }

  let values = $state<RecordValueTemplate[]>([]);
  let sets = $state<RecordSetTemplate[]>([]);
  let filter = $state("");

  function matches(...fields: (string | undefined)[]): boolean {
    const needle = filter.trim().toLowerCase();
    return !needle || fields.some((field) => (field ?? "").toLowerCase().includes(needle));
  }

  const valueSort = new TableSort<RecordValueTemplate>({
    name: (entry) => entry.name,
    type: (entry) => entry.type,
    value: (entry) => entry.value,
  }, "name");
  const setSort = new TableSort<RecordSetTemplate>({
    name: (entry) => entry.name,
    description: (entry) => entry.description,
    records: (entry) => entry.items.length,
    variables: (entry) => entry.variables?.length ?? 0,
  }, "name");

  let visibleValues = $derived(valueSort.apply(values.filter((entry) => matches(entry.name, entry.type, entry.value))));
  let visibleSets = $derived(setSort.apply(sets.filter((entry) =>
    matches(entry.name, entry.description, ...(entry.variables ?? []), ...entry.items.map((item) => item.type)))));
  let types = $state<RecordTypeInfo[]>([]);
  let loading = $state(true);
  let busy = $state(false);

  let valueOpen = $state(false);
  let editingValue = $state<RecordValueTemplate | null>(null);
  let valueName = $state("");
  let valueType = $state("A");
  let valueContent = $state("");

  let setOpen = $state(false);
  let editingSet = $state<RecordSetTemplate | null>(null);
  let setName = $state("");
  let setDescription = $state("");
  let setItems = $state<EditableSetItem[]>([]);

  let deleteTarget = $state<DeleteTarget | null>(null);

  function blankSetItem(): EditableSetItem {
    return { name: "@", type: "A", ttl: 300, values: "" };
  }

  async function load() {
    loading = true;
    try {
      const [catalog, typeList] = await Promise.all([listTemplates(), listRecordTypes()]);
      values = catalog.values;
      sets = catalog.sets;
      types = typeList;
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("templates.error.load_failed"));
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void load();
  });

  function openValue(item: RecordValueTemplate | null = null) {
    editingValue = item;
    valueName = item?.name ?? "";
    valueType = item?.type ?? "A";
    valueContent = item?.value ?? "";
    valueOpen = true;
  }

  async function saveValue() {
    if (!valueName.trim() || !valueContent) {
      toasts.warn(t("templates.error.name_value_required"));
      return;
    }
    busy = true;
    try {
      const input = { name: valueName, type: valueType, value: valueContent };
      if (editingValue) {
        await updateRecordValueTemplate(editingValue.id, input);
      } else {
        await createRecordValueTemplate(input);
      }
      valueOpen = false;
      toasts.ok(editingValue ? t("templates.value.updated") : t("templates.value.created"));
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("templates.value.save_failed"));
    } finally {
      busy = false;
    }
  }

  function openSet(item: RecordSetTemplate | null = null) {
    editingSet = item;
    setName = item?.name ?? "";
    setDescription = item?.description ?? "";
    setItems = item?.items?.length
      ? item.items.map((entry) => ({
          name: entry.name,
          type: entry.type,
          ttl: entry.ttl,
          values: entry.values.join("\n"),
        }))
      : [blankSetItem()];
    setOpen = true;
  }

  function updateSetItem(index: number, patch: Partial<EditableSetItem>) {
    setItems = setItems.map((entry, current) => current === index ? { ...entry, ...patch } : entry);
  }

  function removeSetItem(index: number) {
    if (setItems.length === 1) {
      setItems = [blankSetItem()];
      return;
    }
    setItems = setItems.filter((_, current) => current !== index);
  }

  function setPayloadItems(): RecordSetTemplateItem[] {
    return setItems.map((entry) => ({
      name: entry.name.trim() || "@",
      type: entry.type,
      ttl: Number(entry.ttl) || 300,
      values: entry.values.split(/\r?\n/).filter((value) => value !== ""),
      enabled: true,
    }));
  }

  async function saveSet() {
    if (!setName.trim()) {
      toasts.warn(t("templates.set.name_required"));
      return;
    }
    if (setItems.some((entry) => entry.values.split(/\r?\n/).every((value) => value === ""))) {
      toasts.warn(t("templates.set.values_required"));
      return;
    }
    busy = true;
    try {
      const input = {
        name: setName,
        description: setDescription,
        items: setPayloadItems(),
      };
      if (editingSet) {
        await updateRecordSetTemplate(editingSet.id, input);
      } else {
        await createRecordSetTemplate(input);
      }
      setOpen = false;
      toasts.ok(editingSet ? t("templates.set.updated") : t("templates.set.created"));
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("templates.set.save_failed"));
    } finally {
      busy = false;
    }
  }

  async function confirmDelete() {
    if (!deleteTarget) return;
    busy = true;
    try {
      if (deleteTarget.kind === "value") {
        await deleteRecordValueTemplate(deleteTarget.id);
      } else {
        await deleteRecordSetTemplate(deleteTarget.id);
      }
      toasts.ok(t("templates.message.deleted"));
      deleteTarget = null;
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("templates.error.delete_failed"));
    } finally {
      busy = false;
    }
  }
</script>

<PageHeader title={t("terms.zones")} />

<div class="page-body">
  <ZoneSectionTabs active="templates" />

  {#if loading}
    <LoadingState what={t("nav.templates")} rows={5} />
  {:else}
    <div class="toolbar"><SearchField bind:value={filter} placeholder={t("common.search.placeholder")} /></div>
    <section class="section">
      <div class="section-head template-head">
        <div>
          <h2>{t("records.field.values_long")}</h2>
          <p class="section-hint">{t("templates.values.subtitle")}</p>
        </div>
        {#if auth.isAdmin}
          <button type="button" class="btn primary" onclick={() => openValue()}>{t("templates.value.create")}</button>
        {/if}
      </div>

      {#if values.length === 0}
        <EmptyState title={t("templates.values.empty")} />
      {:else}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <SortHeader sort={valueSort} key="name" label={t("common.field.name")} />
                <SortHeader sort={valueSort} key="type" label={t("common.field.type")} />
                <SortHeader sort={valueSort} key="value" label={t("common.field.value")} />
                {#if auth.isAdmin}<th class="right"></th>{/if}
              </tr>
            </thead>
            <tbody>
              {#each visibleValues as entry (entry.id)}
                <tr class:clickable={auth.isAdmin} onclick={() => { if (auth.isAdmin) openValue(entry); }}>
                  <td class="cell-primary">{entry.name}</td>
                  <td class="mono">{entry.type}</td>
                  <td class="mono template-value">{entry.value}</td>
                  {#if auth.isAdmin}
                    <td class="right template-actions" onclick={(event) => event.stopPropagation()}>
                      <button type="button" class="btn secondary small" onclick={() => openValue(entry)}>{t("common.action.edit")}</button>
                      <button type="button" class="btn danger small" onclick={() => (deleteTarget = { kind: "value", id: entry.id, name: entry.name })}>{t("common.action.delete")}</button>
                    </td>
                  {/if}
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>

    <section class="section">
      <div class="section-head template-head">
        <div>
          <h2>{t("templates.sets.title")}</h2>
          <p class="section-hint">{t("templates.sets.subtitle")}</p>
        </div>
        {#if auth.isAdmin}
          <button type="button" class="btn primary" onclick={() => openSet()}>{t("templates.set.create")}</button>
        {/if}
      </div>

      {#if sets.length === 0}
        <EmptyState title={t("templates.sets.empty")} />
      {:else}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <SortHeader sort={setSort} key="name" label={t("common.field.name")} />
                <SortHeader sort={setSort} key="description" label={t("common.field.description")} />
                <SortHeader sort={setSort} key="records" label={t("terms.records")} />
                <SortHeader sort={setSort} key="variables" label={t("templates.field.variables")} />
                {#if auth.isAdmin}<th class="right"></th>{/if}
              </tr>
            </thead>
            <tbody>
              {#each visibleSets as entry (entry.id)}
                <tr class:clickable={auth.isAdmin} onclick={() => { if (auth.isAdmin) openSet(entry); }}>
                  <td class="cell-primary">{entry.name}</td>
                  <td>{entry.description || "—"}</td>
                  <td>{entry.items.length}</td>
                  <td class="cell-sub">{entry.variables?.length ? entry.variables.map((name) => `{{${name}}}`).join(", ") : "—"}</td>
                  {#if auth.isAdmin}
                    <td class="right template-actions" onclick={(event) => event.stopPropagation()}>
                      <button type="button" class="btn secondary small" onclick={() => openSet(entry)}>{t("common.action.edit")}</button>
                      <button type="button" class="btn danger small" onclick={() => (deleteTarget = { kind: "set", id: entry.id, name: entry.name })}>{t("common.action.delete")}</button>
                    </td>
                  {/if}
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>
  {/if}
</div>

<Modal
  bind:open={valueOpen}
  title={editingValue ? t("templates.value.edit") : t("templates.value.create")}
  confirmLabel={t("common.action.save")}
  {busy}
  onconfirm={saveValue}
  oncancel={() => (valueOpen = false)}
>
  <Field label={t("common.field.name")} hint={t("templates.value.name_hint")}>
    <input type="text" bind:value={valueName} autocomplete="off" />
  </Field>
  <Field label={t("records.field.type")}>
    <select bind:value={valueType}>
      {#each types as entry (entry.name)}
        <option value={entry.name}>{entry.name} — {entry.label}</option>
      {/each}
    </select>
  </Field>
  <Field label={t("common.field.value")} hint={valueType === "MX" || valueType === "SRV" ? t("templates.value.mx_srv_hint") : undefined}>
    <input type="text" bind:value={valueContent} autocomplete="off" spellcheck="false" />
  </Field>
</Modal>

<Modal
  bind:open={setOpen}
  title={editingSet ? t("templates.set.edit") : t("templates.set.create")}
  confirmLabel={t("common.action.save")}
  wide
  {busy}
  onconfirm={saveSet}
  oncancel={() => (setOpen = false)}
>
  <div class="set-meta-grid">
    <Field label={t("common.field.name")}>
      <input type="text" bind:value={setName} autocomplete="off" />
    </Field>
    <Field label={t("common.field.description")} optional>
      <input type="text" bind:value={setDescription} autocomplete="off" />
    </Field>
  </div>

  <p class="section-hint">
    {t("templates.variables_hint", { zone: "{{zone}}", subdomain: "{{subdomain}}", custom: "{{hostname}}" })}
  </p>

  <div class="set-items">
    {#each setItems as entry, index (index)}
      <div class="set-item">
        <div class="set-item-fields">
          <label><span>{t("common.field.name")}</span><input type="text" value={entry.name} oninput={(event) => updateSetItem(index, { name: event.currentTarget.value })} /></label>
          <label><span>{t("common.field.type")}</span><select value={entry.type} onchange={(event) => updateSetItem(index, { type: event.currentTarget.value })}>{#each types as option (option.name)}<option value={option.name}>{option.name}</option>{/each}</select></label>
          <label><span>{t("terms.ttl")}</span><input type="number" min="1" value={entry.ttl} oninput={(event) => updateSetItem(index, { ttl: Number(event.currentTarget.value) || 300 })} /></label>
          <button type="button" class="btn ghost small set-remove" aria-label={t("records.action.remove_numbered", { number: index + 1 })} onclick={() => removeSetItem(index)}>×</button>
        </div>
        <label class="set-values">
          <span>{t("common.field.values")} <small>{t("common.field.one_value_per_line")}</small></span>
          <textarea rows="3" value={entry.values} oninput={(event) => updateSetItem(index, { values: event.currentTarget.value })}></textarea>
        </label>
      </div>
    {/each}
  </div>

  <button type="button" class="btn secondary small" onclick={() => (setItems = [...setItems, blankSetItem()])}>{t("templates.set.add_record")}</button>
</Modal>

<ConfirmDialog
  open={deleteTarget !== null}
  title={deleteTarget ? t("common.action.delete_named", { name: deleteTarget.name }) : t("templates.action.delete")}
  danger
  {busy}
  confirmLabel={t("common.action.delete")}
  facts={deleteTarget ? [[t("common.state.will_be_removed"), deleteTarget.kind === "value" ? t("templates.value.stored_value") : t("templates.field.record_set")]] : []}
  onconfirm={confirmDelete}
  oncancel={() => (deleteTarget = null)}
/>

<style>
  .template-head { align-items: flex-start; gap: 1rem; }
  .template-head > div:first-child { min-width: 0; }
  .template-value { overflow-wrap: anywhere; }
  .template-actions { white-space: nowrap; }
  .set-meta-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; }
  .set-items { display: grid; gap: .8rem; margin: .8rem 0; max-height: 28rem; overflow: auto; padding-right: .2rem; }
  .set-item { border: 1px solid var(--border); border-radius: .65rem; padding: .75rem; background: var(--surface); }
  .set-item-fields { display: grid; grid-template-columns: minmax(9rem, 1fr) 8rem 7rem auto; gap: .6rem; align-items: end; }
  .set-item label, .set-values { display: grid; gap: .3rem; font-size: .82rem; color: var(--text-muted); }
  .set-item input, .set-item select, .set-item textarea { color: var(--text); }
  .set-values { margin-top: .6rem; }
  .set-values small { font-weight: 400; }
  .set-remove { align-self: end; }
  @media (max-width: 760px) {
    .set-meta-grid, .set-item-fields { grid-template-columns: 1fr; }
    .set-remove { justify-self: start; }
  }
</style>
