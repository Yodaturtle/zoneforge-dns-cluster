<script lang="ts">
  import { axisLabel } from "$lib/formatting/date";
  import { t } from "$lib/i18n";
  import type { MetricBucket } from "$lib/api/types";
  import { measuredWidth } from "./chartsize.svelte";

  interface Props {
    buckets: MetricBucket[];
  }

  let { buckets }: Props = $props();

  // The width is measured, not assumed: only then does one SVG unit equal one
  // screen pixel, and the font keeps its size.
  const size = measuredWidth(900);
  let WIDTH = $derived(size.value);
  const HEIGHT = 150;
  const PAD_LEFT = 44;
  const PAD_BOTTOM = 22;
  const PAD_TOP = 10;

  let measured = $derived(buckets.filter((bucket) => bucket.latency_samples > 0));
  let max = $derived(Math.max(1, ...measured.map((bucket) => bucket.latency_ms)));

  // p95 says more than the maximum: a single outlier should not determine the
  // scale.
  let p95 = $derived.by(() => {
    if (measured.length === 0) return 0;
    const sorted = [...measured].map((bucket) => bucket.latency_ms).sort((a, b) => a - b);
    return sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))];
  });

  let bars = $derived.by(() => {
    const plotWidth = WIDTH - PAD_LEFT - 6;
    const plotHeight = HEIGHT - PAD_BOTTOM - PAD_TOP;
    // The bar width depends on all time slots, not only the filled ones -
    // otherwise two measuring points become one wide block.
    const slot = plotWidth / Math.max(buckets.length, 1);

    return buckets.map((bucket, index) => {
      if (bucket.latency_samples === 0) return null;
      const height = Math.max((bucket.latency_ms / max) * plotHeight, 1);
      return {
        x: (PAD_LEFT + index * slot).toFixed(1),
        y: (PAD_TOP + plotHeight - height).toFixed(1),
        width: Math.max(slot - 1, 1).toFixed(1),
        height: height.toFixed(1),
        tone: bucket.latency_ms > 1000 ? "bad" : bucket.latency_ms > 300 ? "warn" : "ok",
      };
    }).filter((bar) => bar !== null);
  });
</script>

{#if measured.length === 0}
  <p class="chart-empty">{t("charts.no_measurements")}</p>
{:else}
  <div class="chart-box" use:size.observe>
  <svg class="chart" viewBox="0 0 {WIDTH} {HEIGHT}" role="img" aria-label={t("charts.api_latency.title")}>
    <text class="chart-axis" x="4" y={PAD_TOP + 10}>{t("common.unit.ms", { value: max })}</text>
    <text class="chart-axis" x="4" y={HEIGHT - PAD_BOTTOM}>0</text>

    {#each bars as bar, index (index)}
      <rect class="chart-bar {bar.tone}" x={bar.x} y={bar.y} width={bar.width} height={bar.height} rx="1" />
    {/each}

    <text class="chart-axis" x={PAD_LEFT} y={HEIGHT - 6}>{axisLabel(buckets[0]?.at, buckets[0]?.at, buckets[buckets.length - 1]?.at)}</text>
    <text class="chart-axis" x={WIDTH - 6} y={HEIGHT - 6} text-anchor="end">
      {axisLabel(buckets[buckets.length - 1]?.at, buckets[0]?.at, buckets[buckets.length - 1]?.at)}
    </text>
  </svg>
</div>

  <p class="chart-note">{t("charts.api_latency.p95", { value: p95 })}</p>
{/if}
