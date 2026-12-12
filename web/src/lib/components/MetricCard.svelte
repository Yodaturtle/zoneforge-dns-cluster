<script lang="ts">
  import { t } from "$lib/i18n";
  import type { Tone } from "$lib/formatting/status";

  interface Props {
    /** The number that matters, for example "2 / 2". */
    value: string;
    label: string;
    /** Set only on deviation: "1 unreachable". */
    detail?: string;
    tone?: Tone;
    /** Share for the bar, 0 to 1. */
    ratio?: number;
    /** Show an indeterminate loader while the metric is being refreshed. */
    loading?: boolean;
    onclick?: () => void;
  }

  let { value, label, detail, tone = "neutral", ratio, loading = false, onclick }: Props = $props();
</script>

<svelte:element
  this={onclick ? "button" : "div"}
  type={onclick ? "button" : undefined}
  role={onclick ? "button" : undefined}
  tabindex={onclick ? 0 : undefined}
  class="metric {tone}"
  class:clickable={Boolean(onclick)}
  {onclick}
>
  <div class="metric-value">
    {#if loading}
      <span class="metric-spinner" role="status" aria-label={t("common.loading_named", { name: label })}></span>
    {:else}
      {value}
    {/if}
  </div>
  <div class="metric-label">{label}</div>
  {#if detail}
    <div class="metric-detail {tone}">{detail}</div>
  {/if}
  {#if ratio !== undefined}
    <div class="metric-bar">
      <span style:width="{Math.round(Math.max(0, Math.min(1, ratio)) * 100)}%"></span>
    </div>
  {/if}
</svelte:element>


<style>
  .metric-spinner {
    display: inline-block;
    width: 1.15rem;
    height: 1.15rem;
    border: 2px solid var(--border);
    border-top-color: var(--accent);
    border-radius: 999px;
    animation: metric-spin .8s linear infinite;
  }
  @keyframes metric-spin { to { transform: rotate(360deg); } }
</style>
