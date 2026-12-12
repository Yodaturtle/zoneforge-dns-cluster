<script lang="ts">
  import { t } from "$lib/i18n";
  import type { RecordValueTemplate } from "$lib/api/types";
  import { matchingNames } from "./value-templates";

  interface Props {
    value: string;
    templates: RecordValueTemplate[];
    placeholder?: string;
    ariaLabel?: string;
    multiline?: boolean;
    rows?: number;
    onvalue: (value: string) => void;
  }

  let {
    value,
    templates,
    placeholder = "",
    ariaLabel = t("common.field.value"),
    multiline = false,
    rows = 6,
    onvalue,
  }: Props = $props();

  let open = $state(false);
  let search = $state("");
  let selected = $state(0);
  let inputElement = $state<HTMLInputElement | HTMLTextAreaElement | null>(null);
  let searchElement = $state<HTMLInputElement | null>(null);

  // If the input matches exactly one stored value, its name follows in
  // brackets. It is not part of the value: it is a label above the field,
  // cannot be selected or deleted and is not saved.
  let matchLabel = $derived(multiline ? "" : matchingNames(templates, value).join(", "));
  // If the value is longer than the field, the text scrolls inside the field.
  // The label would then be in the wrong place and is left out.
  let valueFits = $state(true);

  $effect(() => {
    void value;
    void matchLabel;
    const element = inputElement;
    valueFits = !element || element.scrollWidth <= element.clientWidth;
  });

  let available = $derived(value === "" ? templates : []);
  let filtered = $derived.by(() => {
    const needle = search.trim().toLowerCase();
    if (!needle) return available;
    return available.filter((entry) =>
      entry.name.toLowerCase().includes(needle) || entry.value.toLowerCase().includes(needle));
  });

  $effect(() => {
    if (value !== "") open = false;
  });

  $effect(() => {
    if (!open) return;
    search = "";
    selected = 0;
    queueMicrotask(() => searchElement?.focus());
  });

  function show() {
    if (available.length === 0) return;
    open = true;
  }

  function choose(entry: RecordValueTemplate) {
    onvalue(entry.value);
    open = false;
    queueMicrotask(() => inputElement?.focus());
  }

  function inputKeydown(event: KeyboardEvent) {
    if (event.key === "ArrowDown" && value === "" && available.length > 0) {
      event.preventDefault();
      show();
    }
  }

  function searchKeydown(event: KeyboardEvent) {
    if (event.key === "Escape") {
      event.preventDefault();
      open = false;
      queueMicrotask(() => inputElement?.focus());
      return;
    }
    if (event.key === "ArrowDown") {
      event.preventDefault();
      selected = Math.min(selected + 1, Math.max(0, filtered.length - 1));
      return;
    }
    if (event.key === "ArrowUp") {
      event.preventDefault();
      selected = Math.max(0, selected - 1);
      return;
    }
    if (event.key === "Enter" && filtered[selected]) {
      event.preventDefault();
      choose(filtered[selected]);
    }
  }
</script>

<div class="template-input" class:multiline>
  {#if multiline}
    <textarea
      bind:this={inputElement}
      {rows}
      {placeholder}
      aria-label={ariaLabel}
      value={value}
      oninput={(event) => onvalue(event.currentTarget.value)}
      onkeydown={inputKeydown}
    ></textarea>
  {:else}
    <input
      bind:this={inputElement}
      type="text"
      {placeholder}
      aria-label={ariaLabel}
      autocomplete="off"
      spellcheck="false"
      value={value}
      title={matchLabel ? `${value.trim()} (${matchLabel})` : undefined}
      oninput={(event) => onvalue(event.currentTarget.value)}
      onkeydown={inputKeydown}
    />
    {#if matchLabel && valueFits}
      <div class="template-match" aria-hidden="true">
        <span class="template-match-value">{value}</span><span class="template-match-name">{` (${matchLabel})`}</span>
      </div>
    {/if}
  {/if}

  {#if value === "" && templates.length > 0}
    <button
      type="button"
      class="template-trigger"
      aria-label={t("templates.value.choose")}
      aria-expanded={open}
      aria-haspopup="listbox"
      title={t("templates.value.choose")}
      onclick={() => open ? (open = false) : show()}
    >
      <svg viewBox="0 0 20 20" aria-hidden="true">
        <path d="M5.5 7.5 10 12l4.5-4.5" />
      </svg>
    </button>
  {/if}

  {#if open}
    <div class="template-menu">
      <input
        bind:this={searchElement}
        class="template-search"
        type="search"
        bind:value={search}
        placeholder={t("templates.value.search")}
        aria-label={t("templates.value.search_label")}
        onkeydown={searchKeydown}
      />
      <div class="template-options">
        {#each filtered as entry, index (entry.id + entry.source)}
          <button
            type="button"
            class="template-option"
            class:selected={index === selected}
            onmouseenter={() => (selected = index)}
            onclick={() => choose(entry)}
          >
            <span class="template-option-name">{entry.name}</span>
            <span class="template-option-value mono">{entry.value}</span>
          </button>
        {/each}
        {#if filtered.length === 0}
          <div class="template-empty">{t("templates.value.no_match")}</div>
        {/if}
      </div>
    </div>
  {/if}
</div>

<style>
  .template-input {
    position: relative;
    min-width: 0;
    width: 100%;
    flex: 1 1 auto;
  }
  .template-input > input,
  .template-input > textarea { width: 100%; padding-right: 2.9rem; }
  /* Aligned with the input field: same padding, same font. The value itself
     is invisible and only pushes the name behind the typed text. */
  .template-match {
    position: absolute;
    inset: 0;
    padding: .42rem 2.9rem .42rem .6rem;
    border: 1px solid transparent;
    font-size: 13px;
    line-height: 1.5;
    white-space: pre;
    overflow: hidden;
    pointer-events: none;
    user-select: none;
    -webkit-user-select: none;
  }
  .template-match-value { visibility: hidden; }
  .template-match-name { color: var(--text-muted); }
  .template-trigger {
    position: absolute;
    display: grid;
    place-items: center;
    padding: 0;
    color: var(--text-muted);
    background: color-mix(in srgb, var(--surface-raised) 72%, var(--surface-sunken));
    cursor: pointer;
    transition: color .15s, background .15s, border-color .15s;
  }
  .template-input:not(.multiline) .template-trigger {
    top: 1px;
    right: 1px;
    bottom: 1px;
    width: 2.35rem;
    border: 0;
    border-left: 1px solid var(--border-strong);
    border-radius: 0 calc(var(--radius) - 1px) calc(var(--radius) - 1px) 0;
  }
  .template-input.multiline .template-trigger {
    top: 1px;
    right: 1px;
    width: 2.35rem;
    height: 2.25rem;
    border: 0;
    border-left: 1px solid var(--border-strong);
    border-bottom: 1px solid var(--border-strong);
    border-radius: 0 calc(var(--radius) - 1px) 0 calc(var(--radius) - 1px);
  }
  .template-trigger svg {
    width: 1rem;
    height: 1rem;
    fill: none;
    stroke: currentColor;
    stroke-width: 1.8;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
  .template-trigger:hover {
    color: var(--text);
    border-color: var(--accent);
  }
  .template-trigger:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -3px;
  }
  .template-menu {
    position: absolute;
    z-index: 30;
    bottom: calc(100% + .35rem);
    left: 0;
    right: 0;
    min-width: min(28rem, 85vw);
    padding: .45rem;
    border: 1px solid var(--border);
    border-radius: .65rem;
    background: var(--surface);
    box-shadow: var(--shadow-lg);
  }
  .template-search { width: 100%; }
  .template-options { max-height: 12rem; overflow: auto; padding-top: .35rem; }
  .template-option {
    display: grid;
    width: 100%;
    gap: .15rem;
    padding: .55rem .65rem;
    border: 0;
    border-radius: .45rem;
    background: transparent;
    color: inherit;
    text-align: left;
    cursor: pointer;
  }
  .template-option:hover { box-shadow: inset 3px 0 0 var(--accent); }
  .template-option.selected { background: color-mix(in srgb, var(--surface-raised) 88%, var(--accent) 12%); box-shadow: inset 3px 0 0 var(--accent); }
  .template-option-name { font-weight: 650; }
  .template-option-value { color: var(--text-muted); font-size: .8rem; overflow-wrap: anywhere; }
  .template-empty { padding: .65rem; color: var(--text-muted); font-size: .85rem; }
</style>
