<script lang="ts">
  import { axisLabel } from "$lib/formatting/date";
  import { t } from "$lib/i18n";
  import type { MetricBucket } from "$lib/api/types";
  import { measuredWidth } from "./chartsize.svelte";

  interface Props {
    buckets: MetricBucket[];
    /** Label if there is no data. */
    emptyLabel?: string;
  }

  let { buckets, emptyLabel = t("charts.no_points") }: Props = $props();

  // The width is measured, not assumed: only then does one SVG unit equal one
  // screen pixel, and fonts and lines are not scaled.
  const size = measuredWidth(900);
  let WIDTH = $derived(size.value);
  const HEIGHT = 150;
  const PAD_LEFT = 38;
  const PAD_BOTTOM = 22;
  const PAD_TOP = 10;

  let hasData = $derived(buckets.some((bucket) => bucket.ratio >= 0));

  let geometry = $derived.by(() => {
    const plotWidth = WIDTH - PAD_LEFT - 6;
    const plotHeight = HEIGHT - PAD_BOTTOM - PAD_TOP;
    const step = plotWidth / Math.max(buckets.length - 1, 1);

    const x = (index: number) => PAD_LEFT + index * step;
    const y = (ratio: number) => PAD_TOP + (1 - ratio) * plotHeight;

    // Contiguous sections separately: a line across a gap would claim a course
    // for which there is no measurement.
    const segments: string[] = [];
    let current: string[] = [];

    buckets.forEach((bucket, index) => {
      if (bucket.ratio < 0) {
        if (current.length > 0) segments.push(current.join(" "));
        current = [];
        return;
      }
      current.push(`${current.length === 0 ? "M" : "L"}${x(index).toFixed(1)},${y(bucket.ratio).toFixed(1)}`);
    });
    if (current.length > 0) segments.push(current.join(" "));

    const gaps = buckets
      .map((bucket, index) => ({ bucket, index }))
      .filter(({ bucket }) => bucket.ratio < 0)
      .map(({ index }) => ({
        x: (x(index) - step / 2).toFixed(1),
        width: Math.max(step, 2).toFixed(1),
      }));

    return { plotHeight, segments, gaps, x, y };
  });

  let labels = $derived(
    buckets.length === 0
      ? []
      : [0, Math.floor(buckets.length / 2), buckets.length - 1]
          .filter((index, position, all) => all.indexOf(index) === position)
          .map((index) => ({
            index,
            text: axisLabel(buckets[index]?.at, buckets[0]?.at, buckets[buckets.length - 1]?.at),
            anchor: index === 0 ? "start" : index === buckets.length - 1 ? "end" : "middle",
          })),
  );
</script>

{#if !hasData}
  <p class="chart-empty">{emptyLabel}</p>
{:else}
  <div class="chart-box" use:size.observe>
  <svg class="chart" viewBox="0 0 {WIDTH} {HEIGHT}" role="img" aria-label={t("common.field.history")}>
    {#each [0, 0.5, 1] as level (level)}
      <line class="chart-grid-line"
        x1={PAD_LEFT} y1={geometry.y(level)} x2={WIDTH - 6} y2={geometry.y(level)} />
      <text class="chart-axis" x="4" y={geometry.y(level) + 4}>{Math.round(level * 100)}%</text>
    {/each}

    {#each geometry.gaps as gap, index (index)}
      <rect class="chart-gap" x={gap.x} y={PAD_TOP} width={gap.width} height={geometry.plotHeight} />
    {/each}

    {#each geometry.segments as segment, index (index)}
      <path class="chart-line" d={segment} />
    {/each}

    {#each labels as label (label.index)}
      <text class="chart-axis" x={geometry.x(label.index)} y={HEIGHT - 6} text-anchor={label.anchor}>
        {label.text}
      </text>
    {/each}
  </svg>
</div>

{/if}
