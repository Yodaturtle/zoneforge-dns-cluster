<script lang="ts">
  import { axisLabel } from "$lib/formatting/date";
  import { t, locale } from "$lib/i18n";
  import type { PowerDNSTrafficBucket } from "$lib/api/types";
  import { measuredWidth } from "./chartsize.svelte";

  interface Props { buckets: PowerDNSTrafficBucket[]; }
  let { buckets }: Props = $props();

  const size = measuredWidth(900);
  let width = $derived(size.value);
  const height = 170;
  const padLeft = 52;
  const padBottom = 24;
  const padTop = 10;

  let hasData = $derived(buckets.some((bucket) => bucket.udp_queries > 0 || bucket.tcp_queries > 0));
  let maximum = $derived(Math.max(1, ...buckets.flatMap((bucket) => [bucket.udp_queries, bucket.tcp_queries])));

  let geometry = $derived.by(() => {
    const plotWidth = width - padLeft - 6;
    const plotHeight = height - padBottom - padTop;
    const count = Math.max(buckets.length, 1);
    const step = plotWidth / Math.max(count - 1, 1);
    const x = (index: number) => padLeft + index * step;
    const y = (value: number) => padTop + (1 - value / maximum) * plotHeight;

    const line = (key: "udp_queries" | "tcp_queries") => buckets
      .map((bucket, index) => `${index === 0 ? "M" : "L"}${x(index).toFixed(1)},${y(bucket[key]).toFixed(1)}`)
      .join(" ");

    return { x, y, udp: line("udp_queries"), tcp: line("tcp_queries") };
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

  function compact(value: number): string {
    return new Intl.NumberFormat(locale(), { notation: value >= 10_000 ? "compact" : "standard", maximumFractionDigits: 1 }).format(value);
  }
</script>

{#if buckets.length === 0 || !hasData}
  <p class="chart-empty">{t("charts.traffic.empty")}</p>
{:else}
  <div class="chart-box" use:size.observe>
    <svg class="chart node-latency-chart" viewBox="0 0 {width} {height}" role="img" aria-label={t("charts.traffic.heading")}>
      <line class="chart-grid-line" x1={padLeft} y1={geometry.y(maximum)} x2={width - 6} y2={geometry.y(maximum)} />
      <line class="chart-grid-line" x1={padLeft} y1={geometry.y(0)} x2={width - 6} y2={geometry.y(0)} />
      <text class="chart-axis" x="4" y={padTop + 10}>{compact(maximum)}</text>
      <text class="chart-axis" x="4" y={height - padBottom}>0</text>

      <path class="node-latency-line series-0" d={geometry.udp} />
      <path class="node-latency-line series-1" d={geometry.tcp} />

      {#each labels as label (label.index)}
        <text class="chart-axis" x={geometry.x(label.index)} y={height - 6} text-anchor={label.anchor}>
          {label.text}
        </text>
      {/each}
    </svg>
  </div>

  <div class="node-latency-legend" aria-label={t("common.field.legend")}>
    <span><i class="node-latency-dot series-0"></i>{t("dashboard.traffic.udp")}</span>
    <span><i class="node-latency-dot series-1"></i>{t("dashboard.traffic.tcp")}</span>
  </div>
  <p class="chart-note">
    {t("charts.traffic.explanation")}
  </p>
{/if}
