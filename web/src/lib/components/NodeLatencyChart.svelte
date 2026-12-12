<script lang="ts">
  import { axisLabel } from "$lib/formatting/date";
  import { t } from "$lib/i18n";
  import type { NodeMetricSeries } from "$lib/api/types";
  import { measuredWidth } from "./chartsize.svelte";

  interface Props {
    series: NodeMetricSeries[];
  }

  let { series }: Props = $props();

  const size = measuredWidth(900);
  let width = $derived(size.value);
  const height = 170;
  const padLeft = 44;
  const padBottom = 24;
  const padTop = 10;

  let activeSeries = $derived(
    series.filter((entry) => entry.buckets.some((bucket) => bucket.latency_samples > 0)),
  );

  let maximum = $derived(Math.max(
    1,
    ...activeSeries.flatMap((entry) =>
      entry.buckets
        .filter((bucket) => bucket.latency_samples > 0)
        .map((bucket) => bucket.latency_ms)),
  ));

  let referenceBuckets = $derived(activeSeries[0]?.buckets ?? []);

  let geometry = $derived.by(() => {
    const plotWidth = width - padLeft - 6;
    const plotHeight = height - padBottom - padTop;
    const count = Math.max(referenceBuckets.length, 1);
    const step = plotWidth / Math.max(count - 1, 1);
    const x = (index: number) => padLeft + index * step;
    const y = (latency: number) => padTop + (1 - latency / maximum) * plotHeight;

    const lines = activeSeries.map((entry, seriesIndex) => {
      const segments: string[] = [];
      let current: string[] = [];

      entry.buckets.forEach((bucket, index) => {
        if (bucket.latency_samples <= 0) {
          if (current.length > 0) segments.push(current.join(" "));
          current = [];
          return;
        }
        current.push(`${current.length === 0 ? "M" : "L"}${x(index).toFixed(1)},${y(bucket.latency_ms).toFixed(1)}`);
      });
      if (current.length > 0) segments.push(current.join(" "));

      return { ...entry, seriesIndex, segments };
    });

    return { x, y, lines };
  });

  let labels = $derived(
    referenceBuckets.length === 0
      ? []
      : [0, Math.floor(referenceBuckets.length / 2), referenceBuckets.length - 1]
          .filter((index, position, all) => all.indexOf(index) === position)
          .map((index) => ({
            index,
            text: axisLabel(referenceBuckets[index]?.at, referenceBuckets[0]?.at, referenceBuckets[referenceBuckets.length - 1]?.at),
            anchor: index === 0 ? "start" : index === referenceBuckets.length - 1 ? "end" : "middle",
          })),
  );
</script>

{#if activeSeries.length === 0}
  <p class="chart-empty">{t("charts.api_latency.empty")}</p>
{:else}
  <div class="chart-box" use:size.observe>
    <svg class="chart node-latency-chart" viewBox="0 0 {width} {height}" role="img" aria-label={t("charts.api_latency.heading")}>
      <line class="chart-grid-line" x1={padLeft} y1={geometry.y(maximum)} x2={width - 6} y2={geometry.y(maximum)} />
      <line class="chart-grid-line" x1={padLeft} y1={geometry.y(0)} x2={width - 6} y2={geometry.y(0)} />
      <text class="chart-axis" x="4" y={padTop + 10}>{t("common.unit.ms", { value: maximum })}</text>
      <text class="chart-axis" x="4" y={height - padBottom}>0</text>

      {#each geometry.lines as entry (entry.subject_id)}
        {#each entry.segments as segment, segmentIndex (`${entry.subject_id}-${segmentIndex}`)}
          <path class="node-latency-line series-{entry.seriesIndex % 6}" d={segment} />
        {/each}
      {/each}

      {#each labels as label (label.index)}
        <text class="chart-axis" x={geometry.x(label.index)} y={height - 6} text-anchor={label.anchor}>
          {label.text}
        </text>
      {/each}
    </svg>
  </div>

  <div class="node-latency-legend" aria-label={t("common.field.legend")}>
    {#each geometry.lines as entry (entry.subject_id)}
      <span><i class="node-latency-dot series-{entry.seriesIndex % 6}"></i>{entry.subject_name}</span>
    {/each}
  </div>
  <p class="chart-note">
    {t("charts.api_latency.explanation")}
  </p>
{/if}
