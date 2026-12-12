<script lang="ts">
  interface Tab {
    id: string;
    label: string;
    /** Number next to the title, for example the count of open entries. */
    count?: number;
  }

  interface Props {
    tabs: Tab[];
    active: string;
    onselect: (id: string) => void;
  }

  let { tabs, active, onselect }: Props = $props();
</script>

<div class="tabs" role="tablist">
  {#each tabs as tab (tab.id)}
    <button
      type="button"
      class="tab"
      class:active={tab.id === active}
      role="tab"
      aria-selected={tab.id === active}
      onclick={() => onselect(tab.id)}
    >
      {tab.label}
      {#if tab.count !== undefined}
        <span class="tab-count">{tab.count}</span>
      {/if}
    </button>
  {/each}
</div>
