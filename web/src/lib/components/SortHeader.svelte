<script lang="ts" generics="Row">
  import type { TableSort } from "$lib/table/sort.svelte";

  interface Props {
    sort: TableSort<Row>;
    key: string;
    label: string;
    class?: string;
  }

  let { sort, key, label, class: className = "" }: Props = $props();

  let current = $derived(sort.key === key);
</script>

<th class={className} aria-sort={current ? (sort.ascending ? "ascending" : "descending") : "none"}>
  <button type="button" class="sort" class:current onclick={() => sort.toggle(key)}>
    {label}{current ? (sort.ascending ? " ↑" : " ↓") : ""}
  </button>
</th>
