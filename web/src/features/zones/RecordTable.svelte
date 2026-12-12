<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { t } from "$lib/i18n";
  import type { RRset } from "$lib/api/types";
  import SearchField from "$lib/components/SearchField.svelte";
  import StatusBadge from "$lib/components/StatusBadge.svelte";
  import EmptyState from "$lib/components/EmptyState.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import RecordBulkEditModal from "./RecordBulkEditModal.svelte";
  import RecordBulkDeleteDialog from "./RecordBulkDeleteDialog.svelte";
  import type { RecordBulkTarget } from "./record-bulk";

  interface Props {
    records: RRset[];
    loading: boolean;
    zoneId: string;
    zoneName: string;
    onedit: (rrset: RRset) => void;
    ondelete: (rrset: RRset) => void;
    oneditvalue: (rrset: RRset, content: string) => void;
    ondeletevalue: (rrset: RRset, content: string) => void;
    oncreate: () => void;
    onchanged: () => void;
    canManage?: boolean;
  }

  let {
    records, loading, zoneId, zoneName,
    onedit, ondelete, oneditvalue, ondeletevalue, oncreate, onchanged, canManage = false,
  }: Props = $props();

  let query = $state("");
  let expanded = $state<Set<string>>(new Set());
  let selectedTypes = $state<Set<string>>(new Set());
  let selection = $state<Set<string>>(new Set());
  let selectionAnchor = $state<string | null>(null);
  let bulkOpen = $state(false);
  let bulkDeleteOpen = $state(false);

  const VISIBLE_CONTENTS = 2;

  function key(rrset: RRset): string {
    return `${rrset.name}/${rrset.type}`;
  }

  const DNS_TARGET_TYPES = new Set(["CNAME", "NS", "PTR", "ALIAS", "DNAME"]);

  function withoutRootDot(value: string): string {
    const trimmed = value.trim();
    if (trimmed === ".") return trimmed;
    return trimmed.replace(/\.+$/, "");
  }

  function recordPriority(recordType: string, content: string): string | null {
    if (recordType !== "MX" && recordType !== "SRV") return null;
    const fields = content.trim().split(/\s+/);
    return /^\d+$/.test(fields[0] ?? "") ? fields[0] : null;
  }

  function displayContent(recordType: string, content: string): string {
    if (DNS_TARGET_TYPES.has(recordType)) return withoutRootDot(content);

    const fields = content.trim().split(/\s+/);
    if (recordType === "MX" && fields.length === 2) {
      return withoutRootDot(fields[1]);
    }
    if (recordType === "SRV" && fields.length === 4) {
      return `${fields[1]} ${fields[2]} ${withoutRootDot(fields[3])}`;
    }
    return content;
  }

  function compareRecords(a: RRset, b: RRset): number {
    if (a.relative === "@" && b.relative !== "@") return -1;
    if (b.relative === "@" && a.relative !== "@") return 1;

    const byName = a.relative.localeCompare(b.relative, undefined, {
      sensitivity: "base",
      numeric: true,
    });
    if (byName !== 0) return byName;

    return a.type.localeCompare(b.type, undefined, { sensitivity: "base" });
  }

  let types = $derived([...new Set(records.map((rrset) => rrset.type))].sort());
  let typeFilterLabel = $derived(
    selectedTypes.size === 0
      ? t("records.filter.all_types")
      : selectedTypes.size <= 2
        ? [...selectedTypes].sort().join(", ")
        : t("records.filter.types_count", { count: selectedTypes.size }));

  const recordSort = new TableSort<RRset>({
    name: (rrset) => rrset.relative,
    type: (rrset) => rrset.type,
    ttl: (rrset) => rrset.ttl,
    priority: (rrset) => {
      const value = rrset.contents.map((content) => recordPriority(rrset.type, content)).find((entry) => entry !== null);
      return value === undefined || value === null ? undefined : Number(value);
    },
    content: (rrset) => rrset.contents[0],
  });

  let visible = $derived.by(() => {
    const needle = query.trim().toLowerCase();
    const filtered = records.filter((rrset) => {
      if (selectedTypes.size > 0 && !selectedTypes.has(rrset.type)) return false;
      if (!needle) return true;
      return rrset.relative.toLowerCase().includes(needle)
        || rrset.type.toLowerCase().includes(needle)
        || String(rrset.ttl).includes(needle)
        || rrset.contents.some((content) => content.toLowerCase().includes(needle));
    });

    return recordSort.apply([...filtered].sort(compareRecords));
  });

  let editableVisible = $derived(visible.filter((rrset) => rrset.type !== "SOA"));
  let bulkTargets = $derived.by((): RecordBulkTarget[] =>
    records
      .filter((rrset) => selection.has(key(rrset)) && rrset.type !== "SOA")
      .map((rrset) => ({
        key: key(rrset), zoneId, zoneName, name: rrset.relative,
        type: rrset.type, ttl: rrset.ttl, contents: [...rrset.contents],
      })));

  $effect(() => {
    const alive = new Set(records.map(key));
    const next = new Set([...selection].filter((id) => alive.has(id)));
    if (next.size !== selection.size) selection = next;
  });

  function toggle(rrset: RRset) {
    const next = new Set(expanded);
    const id = key(rrset);
    next.has(id) ? next.delete(id) : next.add(id);
    expanded = next;
  }

  function toggleType(recordType: string) {
    const next = new Set(selectedTypes);
    next.has(recordType) ? next.delete(recordType) : next.add(recordType);
    selectedTypes = next;
  }

  function selectRecord(rrset: RRset, index: number, event: MouseEvent) {
    event.stopPropagation();
    if (!canManage || rrset.type === "SOA") return;

    const checkbox = event.currentTarget as HTMLInputElement;
    const shouldSelect = checkbox.checked;
    const currentKey = key(rrset);
    const next = new Set(selection);

    if (event.shiftKey && selectionAnchor) {
      const anchorIndex = visible.findIndex((entry) => key(entry) === selectionAnchor);
      if (anchorIndex >= 0) {
        const from = Math.min(anchorIndex, index);
        const to = Math.max(anchorIndex, index);
        for (let cursor = from; cursor <= to; cursor++) {
          const candidate = visible[cursor];
          if (candidate.type === "SOA") continue;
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
    for (const rrset of editableVisible) {
      checked ? next.add(key(rrset)) : next.delete(key(rrset));
    }
    selection = next;
  }
</script>

<div class="record-toolbar">
  <SearchField bind:value={query} placeholder={t("records.search")} />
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

{#if canManage}
  <div class="list-primary-action">
    <button type="button" class="btn primary" onclick={oncreate}>{t("records.action.create")}</button>
  </div>
{/if}

{#if canManage}
  <div class="bulk-bar record-bulk-bar" data-testid="record-selection">
    <span>{selection.size === 1 ? t("records.selection.one_selected") : t("records.selection.count", { count: selection.size })}</span>
    <div class="row push-right flush">
      <button type="button" class="btn secondary small" disabled={selection.size === 0} onclick={() => (bulkOpen = true)}>
        {t("records.selection.edit")}
      </button>
      <button type="button" class="btn danger small" disabled={selection.size === 0} onclick={() => (bulkDeleteOpen = true)}>
        {t("records.selection.delete")}
      </button>
      <button type="button" class="btn ghost small" disabled={selection.size === 0} onclick={() => { selection = new Set(); selectionAnchor = null; }}>
        {t("common.action.clear_selection")}
      </button>
    </div>
  </div>
{/if}

<p class="muted small">
  {(query.trim() || selectedTypes.size > 0)
    ? t("records.count_of", { shown: visible.length, total: records.length })
    : `${records.length} ${records.length === 1 ? t("terms.record") : t("terms.records")}`}
</p>

{#if loading}
  <LoadingState what={t("terms.records")} rows={5} />
{:else if records.length === 0}
  <EmptyState title={t("records.empty_zone")}>
    {#snippet actions()}
      {#if canManage}
        <button type="button" class="btn primary" onclick={oncreate}>{t("records.action.create")}</button>
      {/if}
    {/snippet}
  </EmptyState>
{:else if visible.length === 0}
  <EmptyState title={t("records.no_filter_match")} />
{:else}
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          {#if canManage}
            <th class="pick">
              <input
                type="checkbox"
                title={t("records.selection.select_all_editable")}
                checked={editableVisible.length > 0 && editableVisible.every((rrset) => selection.has(key(rrset)))}
                onchange={(event) => selectAllVisible(event.currentTarget.checked)}
              />
            </th>
          {/if}
          <SortHeader sort={recordSort} key="name" label={t("common.field.name")} />
          <SortHeader sort={recordSort} key="type" label={t("common.field.type")} />
          <SortHeader sort={recordSort} key="ttl" label={t("terms.ttl")} />
          <SortHeader sort={recordSort} key="priority" label={t("records.field.priority")} />
          <SortHeader sort={recordSort} key="content" label={t("records.field.content")} />
          <th class="right"></th>
        </tr>
      </thead>
      <tbody>
        {#each visible as rrset, rrsetIndex (key(rrset))}
          {@const isOpen = expanded.has(key(rrset))}
          {@const shown = isOpen ? rrset.contents : rrset.contents.slice(0, VISIBLE_CONTENTS)}
          {@const hidden = rrset.contents.length - shown.length}
          {@const splitTXT = rrset.type === "TXT" && rrset.contents.length > 1}
          <tr
            class="record-row"
            class:row-disabled={rrset.disabled}
            class:record-selected={selection.has(key(rrset))}
          >
            {#if canManage}
              <td class="pick">
                <input
                  type="checkbox"
                  aria-label={t("common.action.select_named_typed", { name: rrset.relative, type: rrset.type })}
                  title={rrset.type === "SOA" ? t("records.bulk.no_soa") : t("common.selection.shift_hint")}
                  checked={selection.has(key(rrset))}
                  disabled={rrset.type === "SOA"}
                  onclick={(event) => selectRecord(rrset, rrsetIndex, event)}
                />
              </td>
            {/if}
            <td class="cell-primary record-name">{rrset.relative}</td>
            <td><StatusBadge label={rrset.type} tone="neutral" plain /></td>
            <td class="mono ttl">{rrset.ttl}</td>
            <td class="mono record-priorities">
              {#if splitTXT}
                <span class="muted">—</span>
              {:else if rrset.type === "MX" || rrset.type === "SRV"}
                {#each shown as content (content)}
                  <div class="record-priority">{recordPriority(rrset.type, content) ?? "—"}</div>
                {/each}
              {:else}
                <span class="muted">—</span>
              {/if}
            </td>

            {#if splitTXT}
              <td class="record-contents txt-record-contents">
                <div class="txt-value-list" aria-label={t("records.txt.value_count", { count: rrset.contents.length })}>
                  {#each rrset.contents as content, valueIndex (`${valueIndex}-${content}`)}
                    <div class="txt-value-item">
                      <div class="record-value" title={content}>{content}</div>
                      {#if canManage}
                        <div class="txt-value-actions">
                          <button
                            type="button"
                            class="btn secondary small"
                            aria-label={t("records.txt.edit_numbered", { number: valueIndex + 1, name: rrset.relative })}
                            onclick={() => oneditvalue(rrset, content)}
                          >
                            {t("common.action.edit")}
                          </button>
                          <button
                            type="button"
                            class="icon-action danger-icon"
                            aria-label={t("records.txt.delete_numbered", { number: valueIndex + 1, name: rrset.relative })}
                            title={t("records.txt.delete_single")}
                            onclick={() => ondeletevalue(rrset, content)}
                          >
                            <svg viewBox="0 0 24 24" aria-hidden="true">
                              <path d="M9 3h6l1 2h4v2H4V5h4l1-2Zm-2 6h10l-.7 11H7.7L7 9Zm3 2v7h2v-7h-2Zm4 0v7h2v-7h-2Z" />
                            </svg>
                          </button>
                        </div>
                      {/if}
                    </div>
                  {/each}
                </div>
              </td>
              <td class="right record-actions txt-rrset-actions">
                {#if canManage}
                  <button
                    type="button"
                    class="btn ghost small"
                    title={t("records.txt.edit_set_hint")}
                    onclick={() => onedit(rrset)}
                  >
                    {t("records.txt.edit_set")}
                  </button>
                {/if}
              </td>
            {:else}
              <td class="record-contents">
                {#each shown as content (content)}
                  <div class="record-value" title={displayContent(rrset.type, content)}>{displayContent(rrset.type, content)}</div>
                {/each}
                {#if hidden > 0}
                  <button type="button" class="linkish" onclick={() => toggle(rrset)}>
                    {t("common.more_count", { count: hidden })}
                  </button>
                {:else if isOpen && rrset.contents.length > VISIBLE_CONTENTS}
                  <button type="button" class="linkish" onclick={() => toggle(rrset)}>
                    {t("common.action.show_less")}
                  </button>
                {/if}
              </td>
              <td class="right record-actions">
                {#if canManage && rrset.type !== "SOA"}
                  <button type="button" class="btn secondary small" onclick={() => onedit(rrset)}>
                    {t("common.action.edit")}
                  </button>
                  <button
                    type="button"
                    class="icon-action danger-icon"
                    aria-label={t("records.action.delete_named", { name: rrset.relative, type: rrset.type })}
                    title={t("records.action.delete_rrset")}
                    onclick={() => ondelete(rrset)}
                  >
                    <svg viewBox="0 0 24 24" aria-hidden="true">
                      <path d="M9 3h6l1 2h4v2H4V5h4l1-2Zm-2 6h10l-.7 11H7.7L7 9Zm3 2v7h2v-7h-2Zm4 0v7h2v-7h-2Z" />
                    </svg>
                  </button>
                {/if}
              </td>
            {/if}
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

<RecordBulkEditModal
  bind:open={bulkOpen}
  targets={bulkTargets}
  oncompleted={() => {
    selection = new Set();
    selectionAnchor = null;
    onchanged();
  }}
/>

<RecordBulkDeleteDialog
  bind:open={bulkDeleteOpen}
  targets={bulkTargets}
  oncompleted={() => {
    selection = new Set();
    selectionAnchor = null;
    onchanged();
  }}
/>

<style>
  .record-toolbar {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 12rem;
    gap: .75rem;
    align-items: end;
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
  .txt-record-contents { padding-block: .48rem; }
  .txt-value-list {
    display: grid;
    gap: .38rem;
  }
  .txt-value-item {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    gap: .65rem;
    align-items: center;
    min-height: 2.3rem;
    padding: .34rem .4rem .34rem .58rem;
    border: 1px solid color-mix(in srgb, var(--border) 82%, transparent);
    border-radius: var(--radius);
    background: color-mix(in srgb, var(--surface-sunken) 72%, transparent);
  }
  .txt-value-item .record-value { min-width: 0; }
  .txt-value-actions {
    display: flex;
    align-items: center;
    gap: .3rem;
    white-space: nowrap;
  }
  .txt-value-actions .icon-action { margin-left: 0; }
  .txt-rrset-actions { vertical-align: middle; }
  @media (max-width: 960px) {
    .txt-value-item { grid-template-columns: 1fr; }
    .txt-value-actions { justify-content: flex-end; }
  }
  @media (max-width: 720px) {
    .record-toolbar { grid-template-columns: 1fr; }
    .filter-menu { left: 0; right: auto; width: min(100%, 18rem); }
  }
</style>
