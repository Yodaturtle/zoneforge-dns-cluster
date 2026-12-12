<script lang="ts">
  import { t } from "$lib/i18n";
  import { tick } from "svelte";
  import {
    emptyRow, exactEntry, kindHeading, kindLabel, linkKey, pickerSections,
    type DirectoryEntry, type LinkRow, type PickerOption,
  } from "./external-links";

  interface Props {
    rows: LinkRow[];
    entries: DirectoryEntry[];
    disabled?: boolean;
  }

  let { rows = $bindable(), entries, disabled = false }: Props = $props();

  // The row whose list is open, and the highlighted entry in it.
  let openKey = $state<number | null>(null);
  let highlighted = $state(0);
  // Opening a row that already has a choice shows everything, not only what
  // matches its own value.
  let filtering = $state(false);
  let container = $state<HTMLDivElement | null>(null);

  function takenExcept(key: number): Set<string> {
    const taken = new Set<string>();
    for (const row of rows) {
      if (row.key !== key && row.kind !== "") taken.add(linkKey(row.kind, row.text));
    }
    return taken;
  }

  let openRow = $derived(rows.find((row) => row.key === openKey) ?? null);
  let sections = $derived(openRow
    ? pickerSections(entries, filtering ? openRow.text : "", takenExcept(openRow.key))
    : []);
  let flat = $derived(sections.flatMap((section) => section.options));

  function update(key: number, change: Partial<LinkRow>) {
    rows = rows.map((row) => row.key === key ? { ...row, ...change } : row);
  }

  function show(row: LinkRow, filter: boolean) {
    openKey = row.key;
    filtering = filter;
    highlighted = 0;
  }

  function close() {
    openKey = null;
  }

  function choose(row: LinkRow, option: PickerOption) {
    update(row.key, {
      kind: option.kind,
      text: option.value,
      external_id: option.id,
      missing: false,
      include_children: option.kind === "group" ? row.include_children : false,
    });
    close();
  }

  function typed(row: LinkRow, value: string) {
    // Typing means nothing is chosen yet. The identifier of the previous
    // choice does not apply to the new text.
    update(row.key, { text: value, kind: "", external_id: "", missing: false });
    show(row, true);
  }

  function left(row: LinkRow) {
    // Input that matches exactly one entry counts as a choice. Anything else
    // stays open and is reported on saving.
    const current = rows.find((entry) => entry.key === row.key);
    if (current && current.kind === "") {
      const match = exactEntry(entries, current.text, takenExcept(current.key));
      if (match) {
        update(current.key, { kind: match.kind, text: match.value, external_id: match.id });
      }
    }
    if (openKey === row.key) close();
  }

  function keydown(event: KeyboardEvent, row: LinkRow) {
    const isOpen = openKey === row.key;

    if (event.key === "ArrowDown") {
      event.preventDefault();
      if (!isOpen) {
        show(row, row.kind === "");
        return;
      }
      highlighted = Math.min(highlighted + 1, Math.max(0, flat.length - 1));
      return;
    }
    if (event.key === "ArrowUp" && isOpen) {
      event.preventDefault();
      highlighted = Math.max(0, highlighted - 1);
      return;
    }
    if (event.key === "Enter" && isOpen) {
      // Otherwise the enter key would submit the whole dialog.
      event.preventDefault();
      if (flat[highlighted]) choose(row, flat[highlighted]);
      return;
    }
    if (event.key === "Escape" && isOpen) {
      // Closes only the list, not the dialog.
      event.preventDefault();
      event.stopPropagation();
      close();
    }
  }

  async function add() {
    const row = emptyRow();
    rows = [...rows, row];
    await tick();
    container?.querySelector<HTMLInputElement>(`[data-row="${row.key}"]`)?.focus();
  }

  function remove(key: number) {
    if (openKey === key) close();
    rows = rows.filter((row) => row.key !== key);
  }

  function optionIndex(option: PickerOption): number {
    return flat.indexOf(option);
  }
</script>

<div class="links-editor" bind:this={container}>
  {#each rows as row (row.key)}
    <div class="link-row">
      <div class="link-line">
        <input
          type="text"
          class="link-input"
          class:mono={row.text !== ""}
          data-row={row.key}
          value={row.text}
          placeholder={t("users.links.search")}
          autocomplete="off"
          spellcheck="false"
          role="combobox"
          aria-label={t("sso.kind.group_or_role")}
          aria-expanded={openKey === row.key}
          aria-controls={`link-options-${row.key}`}
          aria-autocomplete="list"
          {disabled}
          oninput={(event) => typed(row, event.currentTarget.value)}
          onfocus={() => show(row, row.kind === "")}
          onblur={() => left(row)}
          onkeydown={(event) => keydown(event, row)}
        />
        <!-- The column is always there, even empty: so all fields have the same width. -->
        <span class="link-kind">
          {#if row.kind !== ""}
            <span class="badge plain">{kindLabel(row.kind)}</span>
          {:else if row.text.trim() !== ""}
            <span class="badge plain warn">{t("users.links.not_chosen")}</span>
          {/if}
        </span>
        <button
          type="button"
          class="btn ghost small link-remove"
          aria-label={t("sso.assignment.remove")}
          title={t("sso.assignment.remove")}
          {disabled}
          onclick={() => remove(row.key)}
        >×</button>
      </div>

      {#if openKey === row.key}
        <!-- The list is part of the dialog flow, not above it: the dialog clips
             whatever reaches beyond its edge. -->
        <div class="link-options" id={`link-options-${row.key}`} role="listbox">
          {#each sections as section (section.kind)}
            <div class="link-section">{kindHeading(section.kind)}</div>
            {#each section.options as option (option.kind + option.value + option.custom)}
              <!-- mousedown instead of click: the click must not take the focus
                   from the field first, or the list is already closed. -->
              <button
                type="button"
                class="link-option"
                class:selected={optionIndex(option) === highlighted}
                role="option"
                aria-selected={optionIndex(option) === highlighted}
                tabindex="-1"
                onmousedown={(event) => { event.preventDefault(); choose(row, option); }}
                onmouseenter={() => (highlighted = optionIndex(option))}
              >
                <span class="mono link-option-value">{option.value}</span>
                {#if option.custom}<span class="link-option-note">{t("users.links.take_as_is")}</span>{/if}
              </button>
            {/each}
            {#if section.more}
              <div class="link-more">{t("users.links.more_matches")}</div>
            {/if}
          {/each}
          {#if sections.length === 0}
            <div class="link-more">{t("common.search.no_matches")}</div>
          {/if}
        </div>
      {/if}

      {#if row.kind === "group"}
        <label class="checkbox link-children">
          <input
            type="checkbox"
            checked={row.include_children}
            {disabled}
            onchange={(event) => update(row.key, { include_children: event.currentTarget.checked })}
          />
          <span>{t("sso.include_subgroups")}</span>
        </label>
      {/if}
      {#if row.missing}
        <div class="link-missing"><span class="badge warn">{t("sso.state.gone")}</span></div>
      {/if}
    </div>
  {/each}

  <button type="button" class="btn secondary small link-add" {disabled} onclick={add}>
    {t("users.links.add")}
  </button>
</div>

<style>
  .links-editor { display: grid; gap: .6rem; }
  .link-row { display: grid; gap: .35rem; min-width: 0; }
  .link-line { display: grid; grid-template-columns: minmax(0, 1fr) 6.5rem auto; align-items: center; gap: .5rem; min-width: 0; }
  .link-input { min-width: 0; }
  .link-kind { display: flex; }
  .link-children { margin: 0 0 0 .1rem; }
  .link-missing { margin-left: .1rem; }
  .link-add { justify-self: start; }

  .link-options {
    max-height: 15rem;
    overflow-y: auto;
    padding: .3rem;
    border: 1px solid var(--border-strong);
    border-radius: var(--radius);
    background: var(--surface);
  }
  .link-section {
    position: sticky;
    top: -.3rem;
    padding: .4rem .5rem .25rem;
    font-size: 11px;
    font-weight: 650;
    letter-spacing: .04em;
    text-transform: uppercase;
    color: var(--text-muted);
    background: var(--surface-raised);
  }
  .link-option {
    display: grid;
    gap: .1rem;
    width: 100%;
    padding: .4rem .5rem;
    border: 1px solid transparent;
    border-radius: .4rem;
    background: transparent;
    color: inherit;
    font: inherit;
    text-align: left;
    cursor: pointer;
  }
  .link-option.selected { border-color: var(--accent); }
  .link-option-value { overflow-wrap: anywhere; }
  .link-option-note, .link-more { font-size: 12px; color: var(--text-muted); }
  .link-more { padding: .4rem .5rem; }
</style>
