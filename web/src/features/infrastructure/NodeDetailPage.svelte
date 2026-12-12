<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { t } from "$lib/i18n";
  import type { Node, NodeContentZone, NodeContents, NodeDowntime, RRset } from "$lib/api/types";
  import { auth } from "$lib/auth/auth.store.svelte";
  import { router } from "$lib/navigation/router.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";

  import PageHeader from "$lib/components/PageHeader.svelte";
  import StatusBadge from "$lib/components/StatusBadge.svelte";
  import TimeAgo from "$lib/components/TimeAgo.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import SearchField from "$lib/components/SearchField.svelte";
  import EmptyState from "$lib/components/EmptyState.svelte";
  import ConfirmDialog from "$lib/components/ConfirmDialog.svelte";
  import NodeModal from "./NodeModal.svelte";
  import Modal from "$lib/components/Modal.svelte";
  import { ApiError } from "$lib/api/client";
  import { connectionStatusLabel, connectionStatusTone } from "$lib/formatting/status";

  import { nodeStatus } from "$lib/formatting/status";
  import { exactTime, longDuration } from "$lib/formatting/date";
  import {
    deleteNode, getNode, getNodeContents, getNodeDowntimes, listNodes, selftest, setNodeActive, type SelftestResult,
    type Reachability,
  } from "./infrastructure.api";

  interface Props {
    nodeId: string;
  }

  let { nodeId }: Props = $props();

  let node = $state<Node | null>(null);
  let nodes = $state<Node[]>([]);
  let loading = $state(true);
  let loadError = $state("");
  let editOpen = $state(false);
  let deleteOpen = $state(false);
  let deactivateOpen = $state(false);
  let keepActiveOpen = $state(false);
  let failedCheck = $state("");
  let busy = $state(false);

  let findings = $state<string[]>([]);
  let reachability = $state<Reachability[]>([]);
  let reachabilityLoading = $state(false);
  let reachabilityError = $state("");
  let contents = $state<NodeContents | null>(null);
  let contentsLoading = $state(false);
  let contentsError = $state("");
  let contentsQuery = $state("");
  let downtimeHours = $state(24 * 30);
  let downtimes = $state<NodeDowntime[]>([]);
  const downtimeSort = new TableSort<NodeDowntime>({
    start: (incident) => incident.started_at,
    end: (incident) => incident.ongoing ? "9999" : incident.ended_at,
    duration: (incident) => incident.duration_seconds,
    status: (incident) => incident.status,
  }, "start", ["start", "end", "duration"]);
  const contentSort = new TableSort<RRset>({
    name: (rrset) => rrset.relative,
    type: (rrset) => rrset.type,
    value: (rrset) => rrset.contents[0],
    ttl: (rrset) => rrset.ttl,
  });
  let currentDowntime = $state<NodeDowntime | null>(null);
  let downtimesLoading = $state(false);
  let downtimesError = $state("");

  let pageController: AbortController | null = null;

  function isAbortError(error: unknown): boolean {
    return error instanceof DOMException && error.name === "AbortError";
  }

  function restartLoad() {
    pageController?.abort();
    const controller = new AbortController();
    pageController = controller;

    contentsQuery = "";
    contents = null;
    contentsError = "";
    downtimes = [];
    currentDowntime = null;
    downtimesError = "";
    findings = [];
    reachability = [];
    reachabilityError = "";
    void load(nodeId, controller.signal);
  }

  async function load(id: string, signal: AbortSignal) {
    loading = true;
    loadError = "";
    node = null;

    try {
      // The node itself is the only blocking request. Membership information is
      // already part of this response; the page must never wait for unrelated
      // node/cluster lists before it can render.
      node = await getNode(id, signal);
    } catch (error) {
      if (isAbortError(error)) return;
      loadError = error instanceof Error ? error.message : t("nodes.error.load_failed");
      return;
    } finally {
      if (!signal.aborted) loading = false;
    }

    if (signal.aborted || !node) return;

    // Everything below is independent. A slow PowerDNS inventory or metric
    // query may fail without making the complete Node page unusable.
    void loadNodeList(signal);
    void refreshReachability(false, id, signal);
    void loadContents(id, signal);
    void loadDowntimes(id, downtimeHours, signal);
  }

  async function loadNodeList(signal: AbortSignal) {
    try {
      nodes = await listNodes(signal);
    } catch (error) {
      if (isAbortError(error)) return;
      // The list is only needed for edit-dialog validation. Keep the current
      // node available even when the optional list request fails.
      nodes = node ? [node] : [];
    }
  }

  async function loadDowntimes(
    id = nodeId,
    hours = downtimeHours,
    signal = pageController?.signal,
  ) {
    downtimesLoading = true;
    downtimesError = "";
    try {
      const result = await getNodeDowntimes(id, hours, signal);
      if (signal?.aborted) return;
      downtimes = result.incidents ?? [];
      currentDowntime = result.current ?? null;
    } catch (error) {
      if (isAbortError(error)) return;
      downtimes = [];
      currentDowntime = null;
      downtimesError = error instanceof Error ? error.message : t("nodes.error.downtime_load_failed");
    } finally {
      if (!signal?.aborted) downtimesLoading = false;
    }
  }

  async function loadContents(id = nodeId, signal = pageController?.signal) {
    contentsLoading = true;
    contentsError = "";
    try {
      contents = await getNodeContents(id, signal);
    } catch (error) {
      if (isAbortError(error)) return;
      contents = null;
      contentsError = error instanceof Error ? error.message : t("nodes.error.content_load_failed");
    } finally {
      if (!signal?.aborted) contentsLoading = false;
    }
  }

  $effect(() => {
    void nodeId;
    restartLoad();
    return () => pageController?.abort();
  });

  let status = $derived(node ? nodeStatus(node.status) : null);
  let filteredContentZones = $derived.by((): NodeContentZone[] => {
    const needle = contentsQuery.trim().toLowerCase();
    if (!contents) return [];
    const zones = contents.zones ?? [];
    if (!needle) return zones;
    return zones.flatMap((entry) => {
      if (entry.name.toLowerCase().includes(needle)) return [entry];
      const rrsets = (entry.rrsets ?? []).filter((rrset) =>
        rrset.relative.toLowerCase().includes(needle)
        || rrset.type.toLowerCase().includes(needle)
        || rrset.contents.some((value) => value.toLowerCase().includes(needle)));
      return rrsets.length > 0 ? [{ ...entry, rrsets }] : [];
    });
  });

  async function refreshReachability(showToast: boolean, id = nodeId, signal = pageController?.signal) {
    reachabilityLoading = true;
    reachabilityError = "";
    try {
      const result = await selftest(id, signal);
      findings = result.selftest.findings ?? [];
      reachability = result.selftest.reachability ?? [];

      if (showToast) {
        if (result.selftest.ok) {
          toasts.ok(result.selftest.message);
        } else {
          toasts.error(result.selftest.message);
        }
      }
    } catch (error) {
      if (isAbortError(error)) return;
      reachabilityError = error instanceof Error ? error.message : t("nodes.error.connection_test_failed");
      if (showToast) {
        toasts.error(reachabilityError);
      }
    } finally {
      if (!signal?.aborted) reachabilityLoading = false;
    }
  }

  async function test() {
    busy = true;
    try {
      await refreshReachability(true, nodeId, pageController?.signal);
      node = await getNode(nodeId, pageController?.signal);
      await loadDowntimes();
    } catch (error) {
      if (!isAbortError(error)) {
        toasts.error(error instanceof Error ? error.message : t("nodes.error.reload_failed"));
      }
    } finally {
      busy = false;
    }
  }

  async function switchOn() {
    busy = true;
    try {
      const result = await setNodeActive(nodeId, true);
      node = result.node;
      toasts.ok(t("nodes.message.activated"));
      await restartLoad();
    } catch (error) {
      const selftest = error instanceof ApiError ? (error.payload as { selftest?: SelftestResult })?.selftest : undefined;
      toasts.error(selftest?.message ? `${error instanceof Error ? error.message : ""} ${selftest.message}` : (error instanceof Error ? error.message : t("nodes.error.activate_failed")));
    } finally {
      busy = false;
    }
  }

  async function switchOff() {
    busy = true;
    try {
      const result = await setNodeActive(nodeId, false);
      node = result.node;
      deactivateOpen = false;
      keepActiveOpen = false;
      toasts.ok(t("nodes.message.deactivated"));
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("nodes.error.deactivate_failed"));
    } finally {
      busy = false;
    }
  }

  function checkFailedAfterEdit(updated: Node, result: SelftestResult) {
    node = updated;
    failedCheck = result.message;
    keepActiveOpen = true;
  }

  async function confirmDelete() {
    busy = true;
    try {
      await deleteNode(nodeId);
      toasts.ok(t("nodes.message.removed"));
      router.go("/infrastructure/nodes");
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("nodes.error.remove_failed"));
    } finally {
      busy = false;
    }
  }
</script>

<svelte:head>
  <title>{t("nodes.page_title.cluster", { instance: auth.instance?.instance_name ?? t("app.name"), cluster: node?.name ?? t("terms.node") })}</title>
</svelte:head>

{#if loading}
  <PageHeader title={t("terms.node")} back={{ label: t("nav.infrastructure"), href: "/infrastructure/nodes" }} />
  <div class="page-body"><LoadingState what={t("terms.node")} rows={3} /></div>
{:else if loadError || !node || !status}
  <PageHeader title={t("terms.node")} back={{ label: t("nav.infrastructure"), href: "/infrastructure/nodes" }} />
  <div class="page-body">
    <div class="message error node-load-error">
      <strong>{t("nodes.error.detail_load_failed")}</strong>
      <div class="small">{loadError || t("nodes.error.no_usable_state")}</div>
      <div class="row node-load-actions">
        <button type="button" class="btn secondary" onclick={restartLoad}>{t("common.action.retry")}</button>
      </div>
    </div>
  </div>
{:else}
  <PageHeader
    title={node.name}
    subtitle={node.description || node.api_url}
    back={{ label: t("nav.infrastructure"), href: "/infrastructure/nodes" }}
  >
    {#snippet actions()}
      <button type="button" class="btn secondary" disabled={busy} onclick={test}>{t("nodes.action.test_connection")}</button>
      {#if auth.isAdmin}
        <button type="button" class="btn secondary" onclick={() => (editOpen = true)}>{t("common.action.edit")}</button>
        <button type="button" class="btn danger" onclick={() => (deleteOpen = true)}>{t("common.action.remove")}</button>
      {/if}
    {/snippet}
  </PageHeader>

  <div class="page-body node-detail-body">
    <div class="card reachability-card">
      <h2>{t("nodes.reachability.title")}</h2>
      {#if reachabilityLoading}
        <LoadingState what={t("nodes.reachability.short")} rows={2} />
      {:else if reachabilityError}
        <div class="message error compact-message">{reachabilityError}</div>
      {:else if reachability.length > 0}
        <div class="table-wrap">
          <table>
            <thead><tr><th>{t("common.field.address")}</th><th>{t("terms.udp")}</th><th>{t("terms.tcp")}</th><th>{t("common.field.response_time")}</th></tr></thead>
            <tbody>
              {#each reachability as entry (`${entry.family}-${entry.address}`)}
                <tr>
                  <td class="mono">
                    {entry.address}
                    <span class="cell-sub">{entry.family === "ipv6" ? "IPv6" : "IPv4"}</span>
                  </td>
                  <td>
                    <StatusBadge label={entry.udp ? t("nodes.reachability.answers") : t("common.state.no_answer")}
                                 tone={entry.udp ? "ok" : "critical"} />
                  </td>
                  <td>
                    <StatusBadge label={entry.tcp ? t("nodes.reachability.answers") : t("common.state.no_answer")}
                                 tone={entry.tcp ? "ok" : "critical"} />
                  </td>
                  <td class="mono">{entry.udp ? `${entry.latency_ms} ms` : "—"}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
        <p class="section-hint">
          {t("nodes.reachability.hint")}
        </p>
      {:else}
        <p class="section-description">{t("nodes.reachability.no_address")}</p>
      {/if}
    </div>
    {#if findings.length > 0}
      <div class="message warn">
        <strong>
          {findings.length === 1
            ? t("nodes.findings.one")
            : t("nodes.findings.many", { count: findings.length })}
        </strong>
        <div class="small">
          {t("nodes.findings.hint")}
        </div>
        <ul class="finding-list">
          {#each findings as finding (finding)}
            <li>{finding}</li>
          {/each}
        </ul>
      </div>
    {/if}

    <div class="card">
      <div class="node-connection" data-testid="node-connection">
        <StatusBadge label={connectionStatusLabel(node.connection_status)} tone={connectionStatusTone(node.connection_status)} />
        {#if auth.isAdmin}
          <label class="checkbox node-switch">
            <input type="checkbox" checked={node.active} disabled={busy} onchange={(event) => {
              const next = event.currentTarget.checked;
              event.currentTarget.checked = node?.active ?? false;
              if (next) void switchOn();
              else deactivateOpen = true;
            }} data-testid="node-active" />
            <span>{t("connection.field.active")}</span>
          </label>
        {/if}
      </div>
      <dl class="detail-list">
        <div><dt>{t("common.field.status")}</dt><dd><StatusBadge label={status.label} tone={status.tone} /></dd></div>
        {#if node.status_message}
          <div><dt>{t("common.field.message")}</dt><dd class="muted">{node.status_message}</dd></div>
        {/if}
        <div><dt>{t("terms.powerdns")}</dt><dd class="mono">{node.pdns_version ?? node.version ?? t("common.state.unknown_lower")}</dd></div>
        <div><dt>{t("nodes.field.api_url")}</dt><dd class="mono">{node.api_url}</dd></div>
        <div><dt>{t("nodes.field.server_id")}</dt><dd class="mono">{node.server_id}</dd></div>
        <div><dt>{t("nodes.field.transfer_address")}</dt><dd class="mono">{node.transfer_address || t("common.state.not_set_lower")}</dd></div>
        <div><dt>{t("terms.cluster")}</dt><dd>{node.cluster_name || t("nodes.cluster.none")}</dd></div>
        {#if node.mode === "cluster"}
          <div>
            <dt>{t("users.field.role")}</dt>
            <dd>{node.cluster_role === "primary" ? t("terms.primary") : t("terms.secondary")}</dd>
          </div>
        {/if}
        <div><dt>{t("common.field.last_check")}</dt><dd><TimeAgo value={node.last_checked_at} /></dd></div>
        {#if node.status !== "healthy"}
          <div>
            <dt>{t("common.field.incident_since")}</dt>
            <dd>
              {#if currentDowntime}
                <span title={exactTime(currentDowntime.started_at)}>
                  {t(currentDowntime.start_approximate ? "nodes.downtime.since_at_least" : "nodes.downtime.since", { time: exactTime(currentDowntime.started_at) })}
                </span>
                <span class="cell-sub">{t("nodes.downtime.duration", { duration: longDuration(currentDowntime.duration_seconds) })}</span>
              {:else}
                —
              {/if}
            </dd>
          </div>
        {/if}
      </dl>
    </div>

    <section class="card downtime-card">
      <div class="section-head downtime-head">
        <div>
          <h2>{t("nodes.downtime.title")}</h2>
          <p class="section-hint">{t("nodes.downtime.subtitle")}</p>
        </div>
        <select class="inline-select" bind:value={downtimeHours} onchange={() => void loadDowntimes()} aria-label={t("nodes.downtime.period")}>
          <option value={24 * 7}>{t("common.period.days_7")}</option>
          <option value={24 * 30}>{t("common.period.days_30")}</option>
          <option value={24 * 90}>{t("common.period.days_90")}</option>
        </select>
      </div>

      {#if downtimesLoading}
        <LoadingState what={t("nodes.downtime.title")} rows={3} />
      {:else if downtimesError}
        <div class="message error">{downtimesError}</div>
      {:else if downtimes.length === 0}
        <EmptyState title={t("nodes.downtime.none")} />
      {:else}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <SortHeader sort={downtimeSort} key="start" label={t("common.field.start")} />
                <SortHeader sort={downtimeSort} key="end" label={t("common.field.end")} />
                <SortHeader sort={downtimeSort} key="duration" label={t("common.field.duration")} />
                <SortHeader sort={downtimeSort} key="status" label={t("nodes.downtime.status_cause")} />
              </tr>
            </thead>
            <tbody>
              {#each downtimeSort.apply(downtimes) as incident (`${incident.started_at}-${incident.ended_at ?? "ongoing"}`)}
                <tr>
                  <td>
                    {incident.start_approximate ? t("nodes.downtime.since_at_least_time", { time: exactTime(incident.started_at) }) : exactTime(incident.started_at)}
                  </td>
                  <td>
                    {#if incident.ongoing}
                      <StatusBadge label={t("nodes.downtime.ongoing")} tone="critical" />
                    {:else}
                      {exactTime(incident.ended_at)}
                    {/if}
                  </td>
                  <td class="mono">{longDuration(incident.duration_seconds)}</td>
                  <td>
                    <span>{incident.status || t("common.state.unreachable_lower")}</span>
                    {#if incident.message}<span class="cell-sub downtime-message">{incident.message}</span>{/if}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>

    <section class="card node-contents">
      <div class="section-head node-contents-head">
        <div>
          <h2>{t("nodes.content.title")}</h2>
          <p class="section-hint">{t("nodes.content.subtitle")}</p>
        </div>
        <button type="button" class="btn secondary small" disabled={contentsLoading} onclick={() => void loadContents()}>{t("common.action.reload")}</button>
      </div>

      {#if contentsLoading && !contents}
        <LoadingState what={t("nodes.content.label")} rows={6} />
      {:else if contentsError}
        <div class="message error">{contentsError}</div>
      {:else if contents}
        <div class="content-facts">
          <span><strong>{contents.zone_count}</strong> {t("terms.zones")}</span>
          <span><strong>{contents.record_count}</strong> {t("records.field.values_long")}</span>
          <span><strong>{contents.unmanaged_zone_count}</strong> {t("nodes.content.unmanaged")}</span>
          {#if contents.unreadable_zone_count > 0}<span><strong>{contents.unreadable_zone_count}</strong> {t("nodes.content.incomplete")}</span>{/if}
        </div>
        <SearchField
          bind:value={contentsQuery}
          placeholder={t("nodes.content.search")}
          count={t("zones.count_of", { shown: filteredContentZones.length, total: contents.zone_count })}
          label={t("nodes.content.search_label")}
        />

        {#if filteredContentZones.length === 0}
          <EmptyState title={contentsQuery ? t("nodes.content.no_match") : t("nodes.content.empty")} />
        {:else}
          <div class="node-zone-list">
            {#each filteredContentZones as contentZone (contentZone.name)}
              {@const contentRRsets = contentZone.rrsets ?? []}
              <details class="node-zone" open={filteredContentZones.length <= 8 || !!contentsQuery}>
                <summary>
                  <span class="zone-summary-main">
                    <strong class="mono">{contentZone.name}</strong>
                    <span class="cell-sub">{t("nodes.content.zone_summary", { role: contentZone.role || t("nodes.content.unknown_role"), serial: contentZone.serial || "—" })}</span>
                  </span>
                  <StatusBadge
                    label={contentZone.managed ? t("nodes.content.managed") : t("nodes.content.not_managed")}
                    tone={contentZone.managed ? "ok" : "warn"}
                    plain
                  />
                </summary>
                {#if contentZone.error}
                  <div class="message warn compact-message">{contentZone.error}</div>
                {:else if contentRRsets.length === 0}
                  <div class="node-zone-empty">{t("records.empty")}</div>
                {:else}
                  <div class="table-wrap">
                    <table class="records-table">
                      <thead>
                        <tr>
                          <SortHeader sort={contentSort} key="name" label={t("common.field.name")} />
                          <SortHeader sort={contentSort} key="type" label={t("common.field.type")} />
                          <SortHeader sort={contentSort} key="value" label={t("common.field.value")} />
                          <SortHeader sort={contentSort} key="ttl" label={t("terms.ttl")} />
                        </tr>
                      </thead>
                      <tbody>
                        {#each contentSort.apply(contentRRsets) as rrset (`${rrset.relative}-${rrset.type}`)}
                          {#each rrset.contents as value, valueIndex (`${valueIndex}-${value}`)}
                            <tr>
                              <td class="mono">{rrset.relative}</td>
                              <td class="mono">{rrset.type}</td>
                              <td class="mono node-record-value">{value}</td>
                              <td class="mono">{rrset.ttl}</td>
                            </tr>
                          {/each}
                        {/each}
                      </tbody>
                    </table>
                  </div>
                {/if}
              </details>
            {/each}
          </div>
        {/if}
      {/if}
    </section>
  </div>

  <NodeModal bind:open={editOpen} {node} {nodes} onsaved={restartLoad} oncheckfailed={checkFailedAfterEdit} />

  <ConfirmDialog
    bind:open={deactivateOpen}
    title={t("nodes.deactivate.title", { name: node.name })}
    {busy}
    confirmLabel={t("nodes.deactivate.confirm")}
    facts={[
      [t("common.state.will_be_removed"), t("nodes.deactivate.fact_stops")],
      [t("common.state.unchanged"), t("nodes.delete.fact_unchanged")],
    ]}
    onconfirm={switchOff}
    oncancel={() => (deactivateOpen = false)}
  />

  <Modal bind:open={keepActiveOpen} title={t("nodes.keep_active.title")} confirmLabel={t("nodes.keep_active.keep")}
    cancelLabel={t("nodes.keep_active.switch_off")} {busy}
    onconfirm={() => (keepActiveOpen = false)} oncancel={() => void switchOff()}>
    <p>{t("nodes.keep_active.question")}</p>
    {#if failedCheck}<p class="message critical">{failedCheck}</p>{/if}
  </Modal>

  <ConfirmDialog
    bind:open={deleteOpen}
    title={t("nodes.delete.title", { name: node.name })}
    danger
    {busy}
    confirmLabel={t("common.action.remove")}
    facts={[
      [t("common.state.will_be_removed"), t("nodes.delete.fact_removed")],
      [t("common.state.unchanged"), t("nodes.delete.fact_unchanged")],
    ]}
    onconfirm={confirmDelete}
    oncancel={() => (deleteOpen = false)}
  />
{/if}


<style>
  .node-load-error { display: grid; gap: .45rem; }
  .node-connection { display: flex; align-items: center; justify-content: space-between; gap: 1rem; flex-wrap: wrap; padding-bottom: .8rem; margin-bottom: .8rem; border-bottom: 1px solid var(--border); }
  .node-switch { margin: 0; font-weight: 600; }
  .node-load-actions { margin-top: .35rem; }
  .node-contents-head { align-items: flex-start; gap: 1rem; }
  .downtime-head { align-items: flex-start; gap: 1rem; }
  .downtime-message { max-width: 46rem; white-space: normal; overflow-wrap: anywhere; }
  .content-facts { display: flex; flex-wrap: wrap; gap: .6rem 1.2rem; margin: .8rem 0 1rem; color: var(--text-muted); font-size: .85rem; }
  .content-facts strong { color: var(--text); }
  .node-zone-list { display: grid; gap: .55rem; }
  .node-zone { border: 1px solid var(--border); border-radius: .65rem; overflow: hidden; background: var(--surface); }
  .node-zone > summary { display: flex; align-items: center; justify-content: space-between; gap: 1rem; padding: .7rem .8rem; cursor: pointer; list-style-position: inside; }
  .zone-summary-main { display: inline-flex; min-width: 0; flex-direction: column; gap: .15rem; }
  .node-zone .table-wrap { border-top: 1px solid var(--border); }
  .node-zone table { margin: 0; }
  .node-record-value { overflow-wrap: anywhere; white-space: normal; }
  .node-zone-empty { padding: .75rem .9rem; color: var(--text-muted); border-top: 1px solid var(--border); }
  .compact-message { margin: .7rem; }
  @media (max-width: 760px) {
    .node-zone > summary { align-items: flex-start; flex-direction: column; }
  }
</style>
