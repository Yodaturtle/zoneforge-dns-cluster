<script lang="ts">
  import { t } from "$lib/i18n";
  // The search field for all lists: one component keeps height, rounding and
  // focus behaviour the same everywhere.

  interface Props {
    value: string;
    placeholder?: string;
    /** Match count on the right, for example "3 of 12 zones". */
    count?: string;
    label?: string;
  }

  let {
    value = $bindable(),
    placeholder = t("common.search.placeholder"),
    count = "",
    label = t("nav.group.browse"),
  }: Props = $props();
</script>

<div class="search-row">
  <div class="search">
    <svg viewBox="0 0 24 24" fill="none" stroke-width="2" aria-hidden="true">
      <circle cx="11" cy="11" r="7"></circle>
      <path d="m20 20-4-4"></path>
    </svg>

    <input
      type="search"
      aria-label={label}
      {placeholder}
      bind:value
      onkeydown={(event) => { if (event.key === "Escape") value = ""; }}
    />
  </div>

  {#if count}
    <span class="search-count">{count}</span>
  {/if}
</div>

<style>
  .search-row {
    display: flex;
    align-items: center;
    gap: 12px;
    margin-bottom: 1rem;
  }

  .search {
    position: relative;
    flex: 1;
    max-width: 650px;
  }

  .search svg {
    position: absolute;
    left: .65rem;
    top: 50%;
    transform: translateY(-50%);
    width: 15px;
    height: 15px;
    stroke: var(--text-muted);
    pointer-events: none;
  }

  /* The search field deliberately uses exactly the global input design. Only
     the padding is extended for the search icon. */
  .search input {
    width: 100%;
    padding-left: 2.15rem;
    padding-right: .75rem;
  }

  .search-count {
    white-space: nowrap;
    color: var(--muted);
    font-size: .8125rem;
  }

  @media (max-width: 650px) {
    .search-row { flex-direction: column; align-items: stretch; }
  }
</style>
