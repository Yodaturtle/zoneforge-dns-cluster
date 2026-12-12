<script lang="ts">
  interface Props {
    /** One value per measuring point, 1 for fine. Newest on the right. */
    samples: number[];
    /** Label for screen readers. */
    label: string;
  }

  let { samples, label }: Props = $props();
</script>

{#if samples.length === 0}
  <span class="muted small">—</span>
{:else}
  <span class="strip" title={label} aria-label={label}>
    {#each samples as sample, index (index)}
      <span class="strip-cell" class:bad={!sample}></span>
    {/each}
  </span>
{/if}
