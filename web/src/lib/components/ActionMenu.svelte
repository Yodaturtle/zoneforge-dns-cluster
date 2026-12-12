<script lang="ts">
  import { t } from "$lib/i18n";
  interface Item {
    label: string;
    onselect: () => void;
    danger?: boolean;
    disabled?: boolean;
  }

  interface Group {
    label?: string;
    items: Item[];
  }

  interface Props {
    label?: string;
    groups: Group[];
    /** Compact variant for table rows. */
    compact?: boolean;
  }

  let { label = t("common.action.manage"), groups, compact = false }: Props = $props();

  let open = $state(false);
  let wrapper = $state<HTMLDivElement | null>(null);

  function close() { open = false; }

  function onDocumentClick(event: MouseEvent) {
    if (wrapper && !wrapper.contains(event.target as globalThis.Node)) close();
  }
</script>

<svelte:document onclick={open ? onDocumentClick : undefined} />
<svelte:window onkeydown={(event) => { if (event.key === "Escape") close(); }} />

<div class="menu-wrap" bind:this={wrapper}>
  <button
    type="button"
    class="btn {compact ? 'ghost small' : 'secondary'}"
    aria-haspopup="menu"
    aria-expanded={open}
    onclick={(event) => { event.stopPropagation(); open = !open; }}
  >
    {compact ? "…" : label}
  </button>

  {#if open}
    <div class="menu-panel" role="menu">
      {#each groups as group, groupIndex (groupIndex)}
        {#if group.label}
          <div class="menu-label">{group.label}</div>
        {/if}
        {#each group.items as item (item.label)}
          <button
            type="button"
            class="menu-item"
            class:danger={item.danger}
            role="menuitem"
            disabled={item.disabled}
            onclick={() => { close(); item.onselect(); }}
          >
            {item.label}
          </button>
        {/each}
        {#if groupIndex < groups.length - 1}
          <div class="menu-sep"></div>
        {/if}
      {/each}
    </div>
  {/if}
</div>
