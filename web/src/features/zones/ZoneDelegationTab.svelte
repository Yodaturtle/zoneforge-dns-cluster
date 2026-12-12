<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { t } from "$lib/i18n";
  import type { Zone } from "$lib/api/types";
  import { toasts } from "$lib/stores/toasts.store.svelte";

  import StatusBadge from "$lib/components/StatusBadge.svelte";
  import EmptyState from "$lib/components/EmptyState.svelte";
  import { checkDelegation, liveCheck, type DelegationResult, type LiveCheckResult } from "./zones.api";

  interface Props { zone: Zone; }
  let { zone }: Props = $props();

  let delegation = $state<DelegationResult | null>(null);
  let live = $state<LiveCheckResult | null>(null);
  type LiveRow = LiveCheckResult["results"][number];
  const liveSort = new TableSort<LiveRow>({
    node: (row) => row.node_name,
    address: (row) => row.address,
    answer: (row) => row.ok,
    serial: (row) => row.serial,
  });
  let busy = $state(false);

  async function runDelegation() {
    busy = true;
    try {
      delegation = await checkDelegation(zone.id);
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("common.error.check_failed"));
    } finally {
      busy = false;
    }
  }

  async function runLive() {
    busy = true;
    try {
      live = await liveCheck(zone.id);
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("livecheck.error.query_failed"));
    } finally {
      busy = false;
    }
  }
</script>

<p class="section-hint">
  {t("livecheck.explanation")}
</p>

<div class="row no-space-above">
  <button type="button" class="btn secondary" disabled={busy} onclick={runLive}>{t("livecheck.action.query_soa")}</button>
  <button type="button" class="btn secondary" disabled={busy} onclick={runDelegation}>
    {t("livecheck.action.check_delegation")}
  </button>
</div>

{#if live}
  <section class="section">
    <div class="section-head"><h2>{t("livecheck.answers.title")}</h2></div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <SortHeader sort={liveSort} key="node" label={t("terms.node")} />
            <SortHeader sort={liveSort} key="address" label={t("common.field.address")} />
            <SortHeader sort={liveSort} key="answer" label={t("livecheck.field.answer")} />
            <SortHeader sort={liveSort} key="serial" label={t("terms.serial")} />
          </tr>
        </thead>
        <tbody>
          {#each liveSort.apply(live.results) as result, index (index)}
            <tr>
              <td class="cell-primary">{result.node_name}</td>
              <td class="mono">{result.address}</td>
              <td>
                <StatusBadge label={result.ok ? t("livecheck.field.authoritative") : t("common.state.no_answer")}
                             tone={result.ok ? "ok" : "critical"} title={result.message} />
                {#if result.message}
                  <div class="cell-sub">{result.message}</div>
                {/if}
              </td>
              <td class="mono">{result.serial || "—"}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </section>
{/if}

{#if delegation}
  <section class="section">
    <div class="section-head">
      <h2>{t("livecheck.delegation.title")}</h2>
      <StatusBadge
        label={delegation.matches ? t("livecheck.delegation.matches") : t("livecheck.delegation.differs")}
        tone={delegation.matches ? "ok" : "warn"}
      />
    </div>

    {#if delegation.message}
      <p class="section-hint">{delegation.message}</p>
    {/if}

    <div class="card">
      <dl class="detail-list">
        <div>
          <dt>{t("livecheck.delegation.at_parent")}</dt>
          <dd class="mono">{delegation.parent_nameservers?.join(", ") || t("delegation.none_found")}</dd>
        </div>
        <div>
          <dt>{t("livecheck.delegation.in_zone")}</dt>
          <dd class="mono">{delegation.expected_nameservers?.join(", ") || t("common.state.none_lower")}</dd>
        </div>
      </dl>
    </div>
  </section>
{/if}

{#if !live && !delegation}
  <EmptyState title={t("livecheck.empty")} />
{/if}
