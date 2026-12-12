<script lang="ts">
  import { t } from "$lib/i18n";
  interface Props {
    /** What is loading, so a hanging call can be attributed. */
    what?: string;
    rows?: number;
  }

  let { what, rows = 3 }: Props = $props();
</script>

<div class="loading" aria-live="polite" aria-busy="true">
  {#each Array(rows) as _, index (index)}
    <div class="skeleton-row"></div>
  {/each}
  {#if what}
    <span class="loading-label">{t("common.loading.named", { what })}</span>
  {/if}
</div>
