<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { toneRank } from "$lib/table/sort";
  import { t } from "$lib/i18n";
  import type { Cluster, Node, Zone } from "$lib/api/types";
  import { autoRefresh } from "$lib/stores/autorefresh.svelte";
  import { router } from "$lib/navigation/router.svelte";
  import { auth } from "$lib/auth/auth.store.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";

  import PageHeader from "$lib/components/PageHeader.svelte";
  import SearchField from "$lib/components/SearchField.svelte";
  import StatusBadge from "$lib/components/StatusBadge.svelte";
  import TimeAgo from "$lib/components/TimeAgo.svelte";
  import EmptyState from "$lib/components/EmptyState.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import Modal from "$lib/components/Modal.svelte";
  import Field from "$lib/components/Field.svelte";
  import CreateZoneModal from "./CreateZoneModal.svelte";
  import ZoneSectionTabs from "./ZoneSectionTabs.svelte";

  import { dnssecStatus, syncStatus } from "$lib/formatting/status";
  import {
    adoptZone, bulk, getOperation, listClusters, listZonePlacementTargets, listZones, restoreAll, syncZones,
    type DiscoveredZone,
  } from "./zones.api";

  let zones = $state<Zone[]>([]);
  let clusters = $state<Cluster[]>([]);
  let placementClusters = $state<Cluster[]>([]);
  let placementNodes = $state<Node[]>([]);
  let discovered = $state<DiscoveredZone[]>([]);
  let loading = $state(true);
  let syncing = $state(false);
  let remoteRefreshing = $state(false);
  let remoteRefreshInFlight = false;
  let createOpen = $state(false);
  let filter = $state("");
  let selection = $state<Set<string>>(new Set());
  let selectionAnchor = $state<string | null>(null);
  let running = $state<string | null>(null);
  let adoptOpen = $state(false);
  let adoptEntry = $state<DiscoveredZone | null>(null);
  let adoptClusterId = $state("");
  let adopting = $state(false);

  let missing = $derived(zones.filter((zone) => zone.missing_since));
  let localZoneCount = $derived(zones.filter((zone) => zone.remote !== true).length);
  let remoteZoneCount = $derived(zones.filter((zone) => zone.remote === true).length);

  function remoteUsable(zone: Zone): boolean {
    return !zone.remote || (!remoteRefreshing && zone.remote_available !== false && !zone.remote_stale);
  }

  function displayedSync(zone: Zone) {
    if (zone.remote && remoteRefreshing) {
      return { label: t("federation.remote.checking"), tone: "warn" as const, detail: t("federation.remote.checking_cached") };
    }
    return syncStatus(zone);
  }

  function selectZone(zone: Zone, index: number, event: MouseEvent) {
    event.stopPropagation();
    if (!remoteUsable(zone)) return;

    const checkbox = event.currentTarget as HTMLInputElement;
    const shouldSelect = checkbox.checked;
    const next = new Set(selection);

    if (event.shiftKey && selectionAnchor) {
      const anchorIndex = visible.findIndex((entry) => entry.id === selectionAnchor);
      if (anchorIndex >= 0) {
        const from = Math.min(anchorIndex, index);
        const to = Math.max(anchorIndex, index);
        for (let cursor = from; cursor <= to; cursor++) {
          const candidate = visible[cursor];
          if (!remoteUsable(candidate)) continue;
          shouldSelect ? next.add(candidate.id) : next.delete(candidate.id);
        }
      } else {
        shouldSelect ? next.add(zone.id) : next.delete(zone.id);
      }
    } else {
      shouldSelect ? next.add(zone.id) : next.delete(zone.id);
    }

    selection = next;
    selectionAnchor = zone.id;
  }

  /** Follows a background operation until it is finished. */
  async function follow(operationId: string) {
    running = operationId;

    for (let attempt = 0; attempt < 120; attempt++) {
      await new Promise((resolve) => setTimeout(resolve, 2000));

      try {
        const operation = await getOperation(operationId);
        if (operation.status !== "running") {
          running = null;
          toasts.push(operation.message,
            operation.status === "succeeded" ? "ok" : "warn");
          await load();
          return;
        }
      } catch {
        // A hiccup while polling does not end the operation.
      }
    }

    running = null;
    toasts.warn(t("operations.still_running"));
  }

  async function runBulk(action: "refresh" | "snapshot" | "restore") {
    const ids = [...selection];
    if (ids.length === 0) return;

    try {
      const result = await bulk(ids, action);
      selection = new Set();

      if (result.operation) {
        toasts.ok(result.note ?? t("operations.background"));
        void follow(result.operation.id);
        return;
      }

      const failed = (result.results ?? []).filter((entry) => !entry.ok);
      if (failed.length === 0) {
        toasts.ok(t("zones.bulk.done", { done: result.succeeded ?? 0, total: result.total ?? 0 }));
      } else {
        toasts.warn(t("zones.bulk.partial", { done: result.succeeded ?? 0, total: result.total ?? 0, open: failed.map((entry) => entry.zone).join(", ") }));
      }

      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("common.error.action_failed"));
    }
  }

  async function load() {
    const zoneList = await listZones();
    const [localClusters, placementTargets] = await Promise.all([
      auth.isAdmin ? listClusters() : Promise.resolve([]),
      auth.isAdmin ? listZonePlacementTargets() : Promise.resolve({ clusters: [], nodes: [] }),
    ]);
    zones = zoneList;
    clusters = localClusters;
    placementClusters = placementTargets.clusters;
    placementNodes = placementTargets.nodes;

    // After a deletion the selection must not refer to what disappeared.
    const alive = new Set(zones.map((zone) => zone.id));
    selection = new Set([...selection].filter((id) => alive.has(id)));

    loading = false;
  }

  async function refreshRemoteZones(showPending = false) {
    if (remoteRefreshInFlight) return;
    remoteRefreshInFlight = true;
    if (showPending) remoteRefreshing = true;
    try {
      zones = await listZones({ refreshRemote: true });
      const alive = new Set(zones.filter(remoteUsable).map((zone) => zone.id));
      selection = new Set([...selection].filter((id) => alive.has(id)));
    } catch {
      // Cached remote rows remain visible. The next background refresh retries.
    } finally {
      if (showPending) remoteRefreshing = false;
      remoteRefreshInFlight = false;
    }
  }

  async function sync(options: { quiet?: boolean } = {}) {
    syncing = true;
    try {
      const result = await syncZones();
      discovered = result.discovered ?? [];
      await load();

      if (!options.quiet) {
        toasts.ok(result.checked > 0
          ? t("zones.sync.done", { count: result.checked })
          : t("zones.sync.nothing"));
      }
    } catch (error) {
      if (!options.quiet) {
        toasts.error(error instanceof Error ? error.message : t("zones.sync.failed"));
      }
    } finally {
      syncing = false;
    }
  }

  $effect(() => {
    void load().then(() => {
      void refreshRemoteZones(true);
      if (auth.isAdmin) void sync({ quiet: true });
    });
  });

  // Without this interval the state would stay at the time of the page load,
  // although Zoneforge has long checked again in the background. The
  // interval updates only the zones: clusters do not change on their own.
  autoRefresh(() => void refreshZones(), {
    pending: () => zones.some((zone) => !zone.remote && syncStatus(zone).tone !== "ok"),
  });

  async function refreshZones() {
    try {
      zones = await listZones();
      if (zones.some((zone) => zone.remote)) void refreshRemoteZones(false);
    } catch {
      // Again at the next tick.
    }
  }

  function clusterName(zone: Zone): string {
    if (!zone.cluster_id) return t("zones.cluster.none");
    return zone.cluster_name
      ?? clusters.find((cluster) => cluster.id === zone.cluster_id)?.name
      ?? t("zones.cluster.unknown");
  }

  function primaryName(zone: Zone): string {
    return zone.placements.find((placement) => placement.role === "primary")?.node_name ?? "—";
  }

  function secondaryLabel(zone: Zone): string {
    const secondaries = zone.placements.filter((placement) => placement.role === "secondary");
    if (secondaries.length === 0) return "—";

    const broken = secondaries.filter((placement) => placement.observed_state !== "present").length;
    return broken > 0 ? t("zones.secondaries.with_broken", { count: secondaries.length, broken }) : String(secondaries.length);
  }

  function lastCheck(zone: Zone): string {
    const times = zone.placements
      .map((placement) => placement.last_observed_at)
      .filter(Boolean)
      .sort();
    return times[times.length - 1] ?? "";
  }

  const zoneSort = new TableSort<Zone>({
    name: (zone) => zone.name,
    cluster: (zone) => clusterName(zone),
    primary: (zone) => primaryName(zone),
    secondaries: (zone) => secondaryLabel(zone),
    sync: (zone) => toneRank(displayedSync(zone).tone),
    dnssec: (zone) => dnssecStatus(zone.dnssec_state).label,
    checked: (zone) => lastCheck(zone),
  }, "", ["checked"]);

  let matchingZones = $derived.by(() => {
    const needle = filter.trim().toLowerCase();
    const matching = needle
      ? zones.filter((zone) => zone.name.toLowerCase().includes(needle))
      : zones;

    // Notable first: what needs attention is at the top.
    return [...matching].sort((a, b) => {
      const toneA = displayedSync(a).tone === "ok" ? 1 : 0;
      const toneB = displayedSync(b).tone === "ok" ? 1 : 0;
      if (toneA !== toneB) return toneA - toneB;
      return a.name.localeCompare(b.name);
    });
  });

  let visible = $derived(zoneSort.apply(matchingZones));

  const discoveredSort = new TableSort<DiscoveredZone>({
    name: (entry) => entry.name,
    nodes: (entry) => entry.node_names.join(", "),
  }, "name");

  // Only a cluster whose primary already holds the writable copy can adopt a
  // zone; anything else would leave the zone outside its own cluster.
  function adoptable(entry: DiscoveredZone | null, cluster: { primary_node_id: string }): boolean {
    if (!entry) return false;
    const primaries = entry.node_ids.filter((_, index) => entry.roles[index] === "primary" || entry.roles[index] === "native");
    return primaries.length === 0 || primaries.includes(cluster.primary_node_id);
  }

  function openAdopt(entry: DiscoveredZone) {
    adoptEntry = entry;
    adoptClusterId = clusters.find((cluster) => !cluster.remote && adoptable(entry, cluster))?.id ?? "";
    adoptOpen = true;
  }

  async function confirmAdopt() {
    if (!adoptEntry || !adoptClusterId) return;
    adopting = true;
    try {
      await adoptZone(adoptEntry.name, adoptClusterId);
      toasts.ok(t("zones.adopt.done", { name: adoptEntry.name }));
      adoptOpen = false;
      adoptEntry = null;
      await sync({ quiet: true });
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("zones.adopt.failed"));
    } finally {
      adopting = false;
    }
  }
</script>

<PageHeader title={t("terms.zones")} />

<div class="page-body">
  <ZoneSectionTabs active="zones" />
  {#if loading}
    <LoadingState what={t("terms.zones")} rows={5} />
  {:else if zones.length === 0}
    <EmptyState
      title={t("zones.empty")}
      description={discovered.length > 0
        ? t("zones.discovered.found", { count: discovered.length })
        : undefined}
    >
      {#snippet actions()}
        {#if discovered.length > 0}
          <button type="button" class="btn secondary" disabled={syncing} onclick={() => sync()}>
            {syncing ? "…" : t("zones.action.check_existing")}
          </button>
        {/if}
        {#if auth.isAdmin}
          <button type="button" class="btn primary" onclick={() => (createOpen = true)}>
            {t("zones.action.create")}
          </button>
        {/if}
      {/snippet}
    </EmptyState>
  {:else}
    {#if missing.length > 1 && auth.hasGlobalZoneAccess}
      <div class="message error">
        <strong>{t("zones.missing.count", { count: missing.length })}</strong>
        <div class="small">
          {t("zones.missing.not_removed")}
        </div>
        <div class="row">
          <button type="button" class="btn primary small" disabled={running !== null}
                  onclick={async () => {
                    const result = await restoreAll();
                    toasts.ok(result.note ?? t("operations.background"));
                    void follow(result.operation.id);
                  }}>{t("zones.action.restore_all")}</button>
        </div>
      </div>
    {/if}

    {#if running}
      <div class="message warn">
        {t("operations.background_running")}
      </div>
    {/if}

    <SearchField bind:value={filter} placeholder={t("zones.search.placeholder")}
               count={filter.trim()
          ? t("zones.count_of", { shown: visible.length, total: zones.length })
          : `${t("zones.local_count", { count: localZoneCount })} · ${t("zones.remote.count", { count: remoteZoneCount })}`} />

    {#if auth.isAdmin}
      <div class="list-primary-action">
        <button type="button" class="btn primary" onclick={() => (createOpen = true)}>
          {t("zones.action.create")}
        </button>
      </div>
    {/if}

    {#if auth.hasGlobalZoneAccess}
      <div class="bulk-bar" data-testid="zone-selection">
        <span>{selection.size === 1 ? t("zones.selection.one") : t("zones.selection.count", { count: selection.size })}</span>
        <div class="row push-right flush">
          <button type="button" class="btn secondary small" disabled={selection.size === 0} onclick={() => runBulk("refresh")}>
            {t("zones.action.check_state")}
          </button>
          <button type="button" class="btn secondary small" disabled={selection.size === 0} onclick={() => runBulk("snapshot")}>
            {t("snapshots.action.save")}
          </button>
          <button type="button" class="btn ghost small" disabled={selection.size === 0} onclick={() => (selection = new Set())}>
            {t("common.action.clear_selection")}
          </button>
        </div>
      </div>
    {/if}

    {#if visible.length === 0}
      <EmptyState title={t("zones.search.no_match", { filter: filter.trim() })} />
    {:else}
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            {#if auth.hasGlobalZoneAccess}
              <th class="pick">
                <input
                  type="checkbox"
                  title={t("zones.selection.select_visible")}
                  checked={visible.filter(remoteUsable).length > 0 && visible.filter(remoteUsable).every((zone) => selection.has(zone.id))}
                  onchange={(event) => {
                    const next = new Set(selection);
                    for (const zone of visible.filter(remoteUsable)) {
                      event.currentTarget.checked ? next.add(zone.id) : next.delete(zone.id);
                    }
                    selection = next;
                  }}
                />
              </th>
            {/if}
            <SortHeader sort={zoneSort} key="name" label={t("terms.zone")} />
            {#if auth.isAdmin}
              <SortHeader sort={zoneSort} key="cluster" label={t("terms.cluster")} />
              <SortHeader sort={zoneSort} key="primary" label={t("terms.primary")} />
              <SortHeader sort={zoneSort} key="secondaries" label={t("terms.secondaries")} class="secondary" />
            {/if}
            <SortHeader sort={zoneSort} key="sync" label={t("terms.synchronisation")} />
            <SortHeader sort={zoneSort} key="dnssec" label={t("terms.dnssec")} class="secondary" />
            <SortHeader sort={zoneSort} key="checked" label={t("common.field.last_check")} class="secondary" />
          </tr>
        </thead>
        <tbody>
          {#each visible as zone, index (zone.id)}
            {@const sync = displayedSync(zone)}
            {@const usable = remoteUsable(zone)}
            {@const dnssec = dnssecStatus(zone.dnssec_state)}
            <tr class:clickable={usable} class:remote-unavailable={!usable} title={!usable && zone.remote ? t("zones.remote.open_unavailable") : undefined} onclick={() => { if (usable) router.go(`/zones/${zone.id}`); }}>
              {#if auth.hasGlobalZoneAccess}
                <td class="pick">
                  <input
                    type="checkbox"
                    checked={selection.has(zone.id)}
                    disabled={!usable}
                    title={usable ? t("common.selection.shift_hint") : undefined}
                    onclick={(event) => selectZone(zone, index, event)}
                  />
                </td>
              {/if}
              <td>
                <div class="cell-primary">{zone.name}</div>
                {#if zone.remote && auth.isAdmin}
                  <div class="cell-sub">{t("zones.via_instance", { instance: zone.remote_instance_name ?? t("federation.remote_instance") })}</div>
                {:else if zone.remote}
                  <div class="cell-sub">{t("federation.remote_zone")}</div>
                {:else if zone.management_mode === "observed"}
                  <div class="cell-sub">{t("zones.state.observed_only")}</div>
                {/if}
              </td>
              {#if auth.isAdmin}
                <td>
                  <div>{clusterName(zone)}</div>
                  <div class="cell-sub">
                    {zone.remote ? `${zone.remote_instance_name ?? t("federation.remote_short")} · ` : ""}{zone.placements.length} {zone.placements.length === 1 ? t("terms.node") : t("terms.nodes")}
                  </div>
                </td>
                <td>{primaryName(zone)}</td>
                <td class="secondary">{secondaryLabel(zone)}</td>
              {/if}
              <td>
                <div class="status-with-spinner">
                  {#if zone.remote && remoteRefreshing}<span class="inline-spinner" aria-label={t("zones.remote.status_checking")}></span>{/if}
                  <StatusBadge label={sync.label} tone={sync.tone} title={sync.detail} />
                </div>
                {#if sync.detail}
                  <div class="cell-sub">{sync.detail}</div>
                {/if}
              </td>
              <td class="secondary">
                <StatusBadge label={dnssec.label} tone={dnssec.tone} title={dnssec.detail} plain />
              </td>
              <td class="secondary"><TimeAgo value={lastCheck(zone)} /></td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    {/if}

    {#if discovered.length > 0}
      <section class="section">
        <div class="section-head"><h2>{t("zones.discovered.title")}</h2></div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <SortHeader sort={discoveredSort} key="name" label={t("terms.zone")} />
                <SortHeader sort={discoveredSort} key="nodes" label={t("zones.discovered.found_on")} />
                <th class="right"></th>
              </tr>
            </thead>
            <tbody>
              {#each discoveredSort.apply(discovered) as entry (entry.name)}
                <tr>
                  <td class="cell-primary">{entry.name}</td>
                  <td class="cell-sub">
                    {entry.node_names.map((name, index) => `${name} (${entry.roles[index]})`).join(", ")}
                  </td>
                  <td class="right">
                    {#if auth.isAdmin}
                      <button
                        type="button"
                        class="btn secondary small"
                        disabled={clusters.length === 0}
                        title={clusters.length === 0 ? t("zones.discovered.create_cluster_first") : undefined}
                        onclick={() => openAdopt(entry)}
                      >
                        {t("zones.adopt.button")}
                      </button>
                    {/if}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </section>
    {/if}
  {/if}
</div>



<Modal
  bind:open={adoptOpen}
  title={adoptEntry ? t("zones.adopt.title", { name: adoptEntry.name }) : t("zones.adopt.action")}
  confirmLabel={t("zones.adopt.button")}
  busy={adopting}
  onconfirm={adoptClusterId ? confirmAdopt : undefined}
  oncancel={() => { adoptOpen = false; adoptEntry = null; }}
>
  <p class="section-hint">
    {t("zones.adopt.hint")}
  </p>
  {#if adoptClusterId}
    <Field label={t("terms.cluster")}>
      <select bind:value={adoptClusterId}>
        {#each clusters.filter((cluster) => !cluster.remote) as cluster (cluster.id)}
          <option value={cluster.id} disabled={!adoptable(adoptEntry, cluster)}>
            {cluster.name}{adoptable(adoptEntry, cluster) ? "" : t("zones.move.other_primary_suffix")}
          </option>
        {/each}
      </select>
    </Field>
  {:else}
    <p class="message warn">{t("zones.adopt.no_matching_cluster")}</p>
  {/if}
</Modal>

<CreateZoneModal
  bind:open={createOpen}
  clusters={placementClusters}
  nodes={placementNodes}
  oncreated={(zone) => router.go(`/zones/${zone.id}`)}
/>

<style>
  .remote-unavailable { cursor: not-allowed; opacity: .72; }
  .status-with-spinner { display: inline-flex; align-items: center; gap: .45rem; }
  .inline-spinner { width: .75rem; height: .75rem; border: 2px solid var(--border); border-top-color: var(--accent); border-radius: 999px; animation: zoneforge-spin .8s linear infinite; flex: 0 0 auto; }
  @keyframes zoneforge-spin { to { transform: rotate(360deg); } }
</style>
