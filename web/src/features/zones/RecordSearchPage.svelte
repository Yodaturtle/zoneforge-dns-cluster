<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { t } from "$lib/i18n";
  import type { GlobalRecord } from "$lib/api/types";
  import PageHeader from "$lib/components/PageHeader.svelte";
  import SearchField from "$lib/components/SearchField.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import EmptyState from "$lib/components/EmptyState.svelte";
  import StatusBadge from "$lib/components/StatusBadge.svelte";
  import { router } from "$lib/navigation/router.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import ZoneSectionTabs from "./ZoneSectionTabs.svelte";
  import RecordBulkEditModal from "./RecordBulkEditModal.svelte";
  import RecordBulkDeleteDialog from "./RecordBulkDeleteDialog.svelte";
  import type { RecordBulkTarget } from "./record-bulk";
  import { listGlobalRecords } from "./templates.api";

  let records = $state<GlobalRecord[]>([]);
  let unreadable = $state<string[]>([]);
  let loading = $state(true);
  let filter = $state("");
  let zoneFilter = $state("");
  let selectedTypes = $state<Set<string>>(new Set());
  let selection = $state<Set<string>>(new Set());
  let selectionAnchor = $state<string | null>(null);
  let bulkOpen = $state(false);
  let bulkDeleteOpen = $state(false);

  function key(entry: GlobalRecord): string {
    return `${entry.zone_id}:${entry.name}:${entry.type}`;
  }

  async function load() {
    loading = true;
    try {
      const result = await listGlobalRecords();
      records = result.records;
      unreadable = result.unreadable_zones;
      const alive = new Set(records.map(key));
      selection = new Set([...selection].filter((id) => alive.has(id)));
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("record_search.error.load_failed"));
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void load();
  });

  let types = $derived([...new Set(records.map((entry) => entry.type))].sort());
  let zones = $derived.by(() => {
    const seen = new Map<string, string>();
    for (const entry of records) seen.set(entry.zone_id, entry.zone);
    return [...seen.entries()]
      .map(([id, name]) => ({ id, name }))
      .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
  });
  let typeFilterLabel = $derived(
    selectedTypes.size === 0
      ? t("records.filter.all_types")
      : selectedTypes.size <= 2
        ? [...selectedTypes].sort().join(", ")
        : t("records.filter.types_count", { count: selectedTypes.size }));

  const recordSort = new TableSort<GlobalRecord>({
    name: (entry) => entry.name,
    zone: (entry) => entry.zone,
    type: (entry) => entry.type,
    value: (entry) => entry.value,
    ttl: (entry) => entry.ttl,
    origin: (entry) => entry.remote ? (entry.remote_instance ?? t("federation.remote_short")) : t("record_search.local"),
  });

  let visible = $derived.by(() => {
    const needle = filter.trim().toLowerCase();
    return recordSort.apply(records.filter((entry) => {
      if (zoneFilter && entry.zone_id !== zoneFilter) return false;
      if (selectedTypes.size > 0 && !selectedTypes.has(entry.type)) return false;
      if (!needle) return true;
      return [entry.name, entry.zone, entry.type, entry.value]
        .some((value) => value.toLowerCase().includes(needle));
    }));
  });


  let editableVisible = $derived(visible.filter((entry) => entry.type !== "SOA" && entry.can_manage));

  let bulkTargets = $derived.by((): RecordBulkTarget[] =>
    records
      .filter((entry) => selection.has(key(entry)) && entry.type !== "SOA" && entry.can_manage)
      .map((entry) => ({
        key: key(entry), zoneId: entry.zone_id, zoneName: entry.zone,
        name: entry.name, type: entry.type, ttl: entry.ttl,
        contents: [...(entry.values ?? [entry.value])],
      })));

  function toggleType(recordType: string) {
    const next = new Set(selectedTypes);
    next.has(recordType) ? next.delete(recordType) : next.add(recordType);
    selectedTypes = next;
  }

  function openRecord(entry: GlobalRecord) {
    if (entry.can_manage && entry.type !== "SOA") {
      router.go(`/zones/${entry.zone_id}/records/edit/${encodeURIComponent(entry.name)}/${encodeURIComponent(entry.type)}`);
      return;
    }
    router.go(`/zones/${entry.zone_id}/records`);
  }

  function selectRecord(entry: GlobalRecord, index: number, event: MouseEvent) {
    event.stopPropagation();
    if (entry.type === "SOA" || !entry.can_manage) return;

    const checkbox = event.currentTarget as HTMLInputElement;
    const shouldSelect = checkbox.checked;
    const currentKey = key(entry);
    const next = new Set(selection);

    if (event.shiftKey && selectionAnchor) {
      const anchorIndex = visible.findIndex((candidate) => key(candidate) === selectionAnchor);
      if (anchorIndex >= 0) {
        const from = Math.min(anchorIndex, index);
        const to = Math.max(anchorIndex, index);
        for (let cursor = from; cursor <= to; cursor++) {
          const candidate = visible[cursor];
          if (candidate.type === "SOA" || !candidate.can_manage) continue;
          shouldSelect ? next.add(key(candidate)) : next.delete(key(candidate));
        }
      } else {
        shouldSelect ? next.add(currentKey) : next.delete(currentKey);
      }
    } else {
      shouldSelect ? next.add(currentKey) : next.delete(currentKey);
    }

    selection = next;
    selectionAnchor = currentKey;
  }

  function selectAllVisible(checked: boolean) {
    const next = new Set(selection);
    for (const entry of visible) {
      if (entry.type === "SOA" || !entry.can_manage) continue;
      checked ? next.add(key(entry)) : next.delete(key(entry));
    }
    selection = next;
  }
</script>

<PageHeader title={t("terms.zones")} />

<div class="page-body">
  <ZoneSectionTabs active="records" />

  {#if loading}
    <LoadingState what={t("terms.records")} rows={6} />
  {:else}
    <div class="record-search-toolbar">
      <SearchField
        bind:value={filter}
        placeholder={t("record_search.placeholder")}
        count={t("records.count_of", { shown: visible.length, total: records.length })}
      />

      <select bind:value={zoneFilter} aria-label={t("record_search.filter_zone")}>
        <option value="">{t("zones.filter.all")}</option>
        {#each zones as entry (entry.id)}
          <option value={entry.id}>{entry.name}</option>
        {/each}
      </select>

      <details class="filter-dropdown">
        <summary>{typeFilterLabel}</summary>
        <div class="filter-menu">
          <div class="filter-menu-head">
            <strong>{t("terms.record_types")}</strong>
            {#if selectedTypes.size > 0}
              <button type="button" class="linkish" onclick={() => (selectedTypes = new Set())}>{t("common.filter.all")}</button>
            {/if}
          </div>
          {#each types as recordType (recordType)}
            <label>
              <input type="checkbox" checked={selectedTypes.has(recordType)} onchange={() => toggleType(recordType)} />
              <span>{recordType}</span>
            </label>
          {/each}
        </div>
      </details>
    </div>

    <div class="bulk-bar record-bulk-bar" data-testid="record-search-selection">
      <span>{selection.size === 1 ? t("records.selection.one_selected") : t("records.selection.count", { count: selection.size })}</span>
      <div class="row push-right flush">
        <button type="button" class="btn secondary small" disabled={selection.size === 0} onclick={() => (bulkOpen = true)}>{t("records.selection.edit")}</button>
        <button type="button" class="btn danger small" disabled={selection.size === 0} onclick={() => (bulkDeleteOpen = true)}>{t("records.selection.delete")}</button>
        <button type="button" class="btn ghost small" disabled={selection.size === 0} onclick={() => { selection = new Set(); selectionAnchor = null; }}>{t("common.action.clear_selection")}</button>
      </div>
    </div>

    {#if unreadable.length > 0}
      <div class="message warn">
        {unreadable.length === 1
          ? t("record_search.unreadable_one")
          : t("record_search.unreadable_many", { count: unreadable.length })}
        <div class="small">{unreadable.join(", ")}</div>
      </div>
    {/if}

    {#if visible.length === 0}
      <EmptyState title={t("records.no_match")} />
    {:else}
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th class="pick">
                <input
                  type="checkbox"
                  title={t("records.selection.select_all_editable")}
                  checked={editableVisible.length > 0 && editableVisible.every((entry) => selection.has(key(entry)))}
                  disabled={editableVisible.length === 0}
                  onchange={(event) => selectAllVisible(event.currentTarget.checked)}
                />
              </th>
              <SortHeader sort={recordSort} key="name" label={t("terms.record")} />
              <SortHeader sort={recordSort} key="zone" label={t("terms.zone")} />
              <SortHeader sort={recordSort} key="type" label={t("common.field.type")} />
              <SortHeader sort={recordSort} key="value" label={t("common.field.value")} />
              <SortHeader sort={recordSort} key="ttl" label={t("terms.ttl")} />
              <SortHeader sort={recordSort} key="origin" label={t("record_search.origin")} />
            </tr>
          </thead>
          <tbody>
            {#each visible as entry, index (key(entry))}
              <tr class="clickable record-row" class:record-selected={selection.has(key(entry))} onclick={() => openRecord(entry)}>
                <td class="pick">
                  <input
                    type="checkbox"
                    aria-label={t("common.action.select_named_typed", { name: entry.name, type: entry.type })}
                    title={entry.type === "SOA"
                      ? t("records.bulk.no_soa")
                      : !entry.can_manage
                        ? t("records.read_only")
                        : t("common.selection.shift_hint")}
                    checked={selection.has(key(entry))}
                    disabled={entry.type === "SOA" || !entry.can_manage}
                    onclick={(event) => selectRecord(entry, index, event)}
                  />
                </td>
                <td class="cell-primary mono">{entry.name}</td>
                <td>{entry.zone}</td>
                <td><StatusBadge label={entry.type} tone="neutral" plain /></td>
                <td class="mono record-value-cell" title={entry.value}>{entry.value}</td>
                <td class="mono">{entry.ttl}</td>
                <td class="cell-sub">{entry.remote ? (entry.remote_instance ?? t("federation.remote_short")) : t("record_search.local")}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      <p class="hint">{t("record_search.row_hint")}</p>
    {/if}
  {/if}
</div>

<RecordBulkEditModal
  bind:open={bulkOpen}
  targets={bulkTargets}
  oncompleted={() => {
    selection = new Set();
    selectionAnchor = null;
    void load();
  }}
/>

<RecordBulkDeleteDialog
  bind:open={bulkDeleteOpen}
  targets={bulkTargets}
  oncompleted={() => {
    selection = new Set();
    selectionAnchor = null;
    void load();
  }}
/>

<style>
  .record-search-toolbar {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 16rem 12rem;
    gap: .75rem;
    align-items: end;
  }
  .record-value-cell {
    width: 36%;
    max-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .filter-dropdown { position: relative; }
  .filter-dropdown > summary {
    list-style: none;
    min-height: 2.55rem;
    display: flex;
    align-items: center;
    padding: .55rem .75rem;
    border: 1px solid var(--border-strong);
    border-radius: var(--radius);
    background: var(--surface);
    cursor: pointer;
  }
  .filter-dropdown > summary::-webkit-details-marker { display: none; }
  .filter-dropdown > summary::after { content: "⌄"; margin-left: auto; color: var(--text-muted); }
  .filter-menu {
    position: absolute;
    z-index: 20;
    top: calc(100% + .35rem);
    right: 0;
    width: 15rem;
    max-height: 19rem;
    overflow: auto;
    border: 1px solid var(--border-strong);
    border-radius: var(--radius);
    background: var(--surface);
    box-shadow: var(--shadow-md);
    padding: .45rem;
  }
  .filter-menu-head { display: flex; align-items: center; gap: .5rem; padding: .35rem .45rem .5rem; }
  .filter-menu-head .linkish { margin-left: auto; }
  .filter-menu label { display: flex; align-items: center; gap: .6rem; padding: .4rem .45rem; border-radius: .4rem; cursor: pointer; }
  .filter-menu label:hover { color: var(--accent); }
  .record-bulk-bar { margin-top: .75rem; }
  @media (max-width: 900px) {
    .record-search-toolbar { grid-template-columns: 1fr 1fr; }
    .record-search-toolbar > :first-child { grid-column: 1 / -1; }
  }
  @media (max-width: 720px) {
    .record-search-toolbar { grid-template-columns: 1fr; }
    .record-search-toolbar > :first-child { grid-column: auto; }
    .filter-menu { left: 0; right: auto; width: min(100%, 18rem); }
  }
</style>
