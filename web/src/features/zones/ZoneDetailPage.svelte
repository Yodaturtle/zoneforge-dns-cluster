<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { toneRank } from "$lib/table/sort";
  import type { Placement } from "$lib/api/types";
  import { t, locale } from "$lib/i18n";
  import type { Cluster, RRset, Zone } from "$lib/api/types";
  import { autoRefresh } from "$lib/stores/autorefresh.svelte";
  import { auth } from "$lib/auth/auth.store.svelte";
  import { router } from "$lib/navigation/router.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import { download } from "$lib/api/client";

  import PageHeader from "$lib/components/PageHeader.svelte";
  import Tabs from "$lib/components/Tabs.svelte";
  import StatusBadge from "$lib/components/StatusBadge.svelte";
  import TimeAgo from "$lib/components/TimeAgo.svelte";
  import { relativeTime } from "$lib/formatting/date";
  import ActionMenu from "$lib/components/ActionMenu.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import ConfirmDialog from "$lib/components/ConfirmDialog.svelte";
  import EmptyState from "$lib/components/EmptyState.svelte";
  import RecordModal from "./RecordModal.svelte";
  import TXTRecordValueModal from "./TXTRecordValueModal.svelte";
  import RecordTemplateInsertModal from "./RecordTemplateInsertModal.svelte";
  import RecordTable from "./RecordTable.svelte";
  import ImportModal from "./ImportModal.svelte";
  import ZoneDnssecTab from "./ZoneDnssecTab.svelte";
  import ZoneHistoryTab from "./ZoneHistoryTab.svelte";
  import ZoneRegistrationTab from "./ZoneRegistrationTab.svelte";
  import ZoneRegistrationSummary from "./ZoneRegistrationSummary.svelte";
  import ZoneSummary from "./ZoneSummary.svelte";
  import SOAEditModal from "./SOAEditModal.svelte";

  import { dnssecStatus, observedState, syncStatus } from "$lib/formatting/status";
  import {
    deleteRecord, deleteTXTRecordValue, deleteZone, getZone, listClusters, listRecords,
    moveToCluster, pushZone, refreshZone, repairMasters, restoreZone, setManagementMode,
  } from "./zones.api";

  interface Props {
    zoneId: string;
    /** The active tab is part of the address, so it can be shared. */
    tab?: string;
    editName?: string;
    editType?: string;
  }

  let { zoneId, tab: routeTab = "records", editName, editType }: Props = $props();

  let zone = $state<Zone | null>(null);
  const placementSort = new TableSort<Placement>({
    node: (placement) => placement.node_name,
    role: (placement) => placement.role !== "primary",
    state: (placement) => toneRank(observedState(placement.observed_state).tone),
    serial: (placement) => placement.observed_serial,
    checked: (placement) => placement.last_observed_at,
  }, "role", ["checked"]);
  let records = $state<RRset[]>([]);
  let clusters = $state<Cluster[]>([]);
  let loading = $state(true);
  let recordsLoading = $state(false);
  let remoteChecking = $state(false);


  let recordModalOpen = $state(false);
  let editing = $state<RRset | null>(null);
  let deletingRecord = $state<RRset | null>(null);
  let editingTXTValue = $state<{ rrset: RRset; content: string } | null>(null);
  let txtValueModalOpen = $state(false);
  let deletingTXTValue = $state<{ rrset: RRset; content: string } | null>(null);
  let importOpen = $state(false);
  let templateInsertOpen = $state(false);
  let soaOpen = $state(false);
  let deepLinkAttempted = $state(false);
  let deleteOpen = $state(false);
  let deleteOnNodes = $state(true);
  let busy = $state(false);

  // Findings of the analysis. Filled only after a run: Zoneforge does not
  // compare intent and observation unasked on every page load.
  let clusterOpen = $state(false);
  let selectedCluster = $state("");
  let modeOpen = $state(false);
  let observedOnly = $derived(!!zone && !zone.remote && zone.management_mode === "observed");


  async function load() {
    zone = await getZone(zoneId);
    if (!zone.remote && auth.isAdmin) {
      clusters = await listClusters();
    } else {
      clusters = [];
    }
    loading = false;

    if (zone.remote) {
      remoteChecking = true;
      recordsLoading = true;
      try {
        zone = await refreshZone(zoneId);
      } catch {
        // Refresh marks the connection/cache stale. Reload that local state so
        // the page becomes read-only immediately without waiting on more calls.
        try { zone = await getZone(zoneId); } catch { /* keep the cached view */ }
      } finally {
        remoteChecking = false;
      }
      await loadRecords();
      openDeepLinkedRecord();
      return;
    }

    await loadRecords();
    openDeepLinkedRecord();

    // Local zones get the same cache-first behaviour: render first, then check.
    try {
      zone = await refreshZone(zoneId);
    } catch {
      // A failed background check does not make the page unusable.
    }
  }

  async function loadRecords() {
    if (!zone) return;
    const primary = zone.placements.find((placement) => placement.role === "primary");
    if (!zone.remote && auth.isAdmin && !primary) return;

    recordsLoading = true;
    try {
      records = await listRecords(zoneId);
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("records.error.load_failed"));
    } finally {
      recordsLoading = false;
    }
  }

  $effect(() => {
    void zoneId;
    void editName;
    void editType;
    deepLinkAttempted = false;
    loading = true;
    void load();
  });

  function openDeepLinkedRecord() {
    if (!editName || !editType || deepLinkAttempted) return;
    deepLinkAttempted = true;
    if (!canEditContent) {
      toasts.warn(t("records.error.no_permission"));
      router.go(`/zones/${zoneId}/records`, { replace: true });
      return;
    }
    const target = records.find((entry) =>
      entry.relative === editName && entry.type.toUpperCase() === editType.toUpperCase());
    if (!target) {
      toasts.warn(t("records.error.no_longer_present"));
      router.go(`/zones/${zoneId}/records`, { replace: true });
      return;
    }
    editing = target;
    recordModalOpen = true;
  }

  $effect(() => {
    if (!editName || !editType || !deepLinkAttempted || recordModalOpen) return;
    router.go(`/zones/${zoneId}/records`, { replace: true });
  });


  // Without this interval the state would stay at the time of the page load,
  // although Zoneforge has long checked again in the background.
  //
  // The interval fetches only the state, not the whole page: records, nodes
  // and clusters do not change on their own, and reloading them made the
  // table flicker on every pass.
  autoRefresh(() => void refreshState(), {
    pending: () => !!zone && syncStatus(zone).tone !== "ok",
  });

  async function refreshState() {
    if (zone?.remote) {
      const wasUnavailable = zone.remote_available === false || zone.remote_stale === true;
      try {
        zone = await refreshZone(zoneId);
        if (wasUnavailable && zone.remote_available !== false && !zone.remote_stale) {
          await loadRecords();
        }
      } catch {
        try { zone = await getZone(zoneId); } catch { /* retry next tick */ }
      }
      return;
    }
    try {
      zone = await getZone(zoneId);
    } catch {
      // Again at the next tick.
    }
  }

  let primaryPlacement = $derived(zone?.placements.find((placement) => placement.role === "primary"));
  let clusterName = $derived(
    zone?.cluster_name ?? (zone?.cluster_id ? clusters.find((entry) => entry.id === zone!.cluster_id)?.name : undefined));

  let sync = $derived(zone
    ? (zone.remote && remoteChecking
        ? { label: t("federation.remote.checking"), tone: "warn" as const, detail: t("federation.remote.checking_cached") }
        : syncStatus(zone))
    : null);

  let brokenSecondaries = $derived(
    (zone?.placements ?? []).filter(
      (placement) => placement.role === "secondary" && placement.observed_state !== "present"));

  // Derived beforehand, because inside a snippet the narrowing of zone no
  // longer applies: the value can change between declaration and execution.
  let dnssecView = $derived(
    zone && zone.dnssec_state !== "unsigned" ? dnssecStatus(zone.dnssec_state) : null);
  let isRemoteZone = $derived(zone?.remote ?? false);
  let remoteAvailable = $derived(!zone?.remote || (!remoteChecking && zone.remote_available !== false && !zone.remote_stale));
  let canManageZone = $derived((zone?.can_manage ?? false) && remoteAvailable);
  // An observed zone is never written by Zoneforge, so its content is read-only here.
  let canEditContent = $derived(canManageZone && !observedOnly);

  $effect(() => {
    if (!zone?.remote || remoteAvailable) return;
    recordModalOpen = false;
    editingTXTValue = null;
    txtValueModalOpen = false;
    deletingTXTValue = null;
    templateInsertOpen = false;
    soaOpen = false;
    deletingRecord = null;
  });


  async function run(action: () => Promise<{ operation?: { message: string } }>, fallback: string) {
    busy = true;
    try {
      const result = await action();
      toasts.ok(result.operation?.message ?? fallback);
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("common.error.action_failed"));
    } finally {
      busy = false;
    }
  }

  async function confirmRecordDelete() {
    if (!deletingRecord) return;

    busy = true;
    try {
      await deleteRecord(zoneId, deletingRecord.relative, deletingRecord.type);
      toasts.ok(t("records.message.rrset_deleted"));
      deletingRecord = null;
      await loadRecords();
      try { zone = await refreshZone(zoneId); } catch { /* keep the current view */ }
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("records.error.delete_failed"));
    } finally {
      busy = false;
    }
  }

  async function confirmTXTValueDelete() {
    if (!deletingTXTValue) return;

    busy = true;
    try {
      const { rrset, content } = deletingTXTValue;
      await deleteTXTRecordValue(zoneId, rrset.relative, rrset.ttl, content);
      toasts.ok(t("records.message.txt_value_deleted"));
      deletingTXTValue = null;
      await loadRecords();
      try { zone = await refreshZone(zoneId); } catch { /* keep the current view */ }
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("records.error.txt_value_delete_failed"));
    } finally {
      busy = false;
    }
  }

  async function confirmDelete() {
    busy = true;
    try {
      const result = await deleteZone(zoneId, deleteOnNodes);
      toasts.ok(result.operation?.message ?? result.note ?? t("zones.message.removed"));
      deleteOpen = false;
      router.go("/zones");
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("zones.error.remove_failed"));
    } finally {
      busy = false;
    }
  }

  let tab = $derived(routeTab);

  let tabs = $derived(zone?.remote
    ? [
        { id: "records", label: t("terms.records"), count: records.length },
        { id: "registration", label: t("registration.title") },
        ...(auth.isAdmin ? [{ id: "topology", label: t("zones.tab.topology"), count: zone?.placements.length }] : []),
      ]
    : [
        { id: "records", label: t("terms.records"), count: records.length },
        { id: "registration", label: t("registration.title") },
        ...(auth.isAdmin ? [{ id: "topology", label: t("zones.tab.topology"), count: zone?.placements.length }] : []),
        { id: "dnssec", label: t("terms.dnssec") },
        { id: "history", label: t("common.field.history") },
      ]);
</script>

<svelte:head>
  <title>{t("zones.page_title", { instance: auth.instance?.instance_name ?? t("app.name"), zone: zone?.name ?? t("terms.zone") })}</title>
</svelte:head>

{#if loading || !zone}
  <PageHeader title={t("terms.zone")} back={{ label: t("terms.zones"), href: "/zones" }} />
  <div class="page-body"><LoadingState what={t("terms.zone")} rows={4} /></div>
{:else}
  <PageHeader
    title={zone.name}
    subtitle={auth.isAdmin
      ? (zone.remote
          ? `${zone.remote_instance_name ?? t("federation.remote_instance")} · ${t("zones.remote.zone")}`
          : (clusterName ? t("zones.detail.cluster", { name: clusterName }) : t("zones.detail.legacy_zone")))
      : (zone.remote ? t("federation.remote_zone") : t("zones.detail.managed_zone"))}
    back={{ label: t("terms.zones"), href: "/zones" }}
  >
    {#snippet status()}
      {#if sync}
        <StatusBadge label={sync.label} tone={sync.tone} title={sync.detail} />
      {/if}
      {#if observedOnly}
        <StatusBadge label={t("zones.mode.observed_badge")} tone="neutral" title={t("zones.mode.observed_title")} />
      {/if}
      {#if dnssecView}
        <StatusBadge
          label={`DNSSEC ${dnssecView.label}`}
          tone={dnssecView.tone}
          title={dnssecView.detail}
        />
      {/if}
    {/snippet}

    {#snippet actions()}
      {#if canManageZone}
        {#if isRemoteZone}
          <ActionMenu groups={[
            {
              label: t("federation.remote_instance"),
              items: [
                { label: t("zones.action.refresh_from_remote"), onselect: () => run(async () => { await refreshZone(zoneId); return {}; }, t("zones.message.remote_refreshed")) },
                { label: t("zones.action.remote_push"), onselect: () => run(() => pushZone(zoneId), t("zones.message.remote_pushed")) },
              ],
            },
            {
              label: t("zones.tab.data"),
              items: [{ label: t("records.action.insert_template"), onselect: () => (templateInsertOpen = true) }],
            },
          ]} />
        {:else}
          <ActionMenu groups={[
            {
              label: t("terms.synchronisation"),
              items: [
                {
                  label: t("zones.action.force_sync"),
                  onselect: () => run(() => repairMasters(zoneId), t("zones.message.sync_forced")),
                },
                ...(auth.isAdmin
                  ? [{
                      label: observedOnly ? t("zones.mode.action_manage") : t("zones.mode.action_observe"),
                      onselect: () => (modeOpen = true),
                    }, {
                      label: t("zones.action.assign_cluster"),
                      onselect: () => {
                        selectedCluster = zone?.cluster_id ?? clusters[0]?.id ?? "";
                        clusterOpen = true;
                      },
                    }]
                  : []),
              ],
            },
            {
              label: t("zones.tab.data"),
              items: [
                ...(observedOnly ? [] : [
                  { label: t("records.action.insert_template"), onselect: () => (templateInsertOpen = true) },
                  { label: t("zones.action.import"), onselect: () => (importOpen = true) },
                ]),
                { label: t("zones.action.export"), onselect: () => download(`/api/v1/zones/${zoneId}/export`) },
              ],
            },
            { items: [{ label: t("zones.action.delete"), danger: true, onselect: () => (deleteOpen = true) }] },
          ]} />
        {/if}
      {/if}
    {/snippet}
  </PageHeader>

  <div class="page-body">
    {#if zone.remote && remoteChecking}
      <div class="message info remote-probe-message">
        <span class="inline-spinner" aria-hidden="true"></span>
        <div><strong>{t("zones.remote.checking")}</strong><div class="small">{t("zones.remote.checking_cached")}</div></div>
      </div>
    {:else if zone.remote && !remoteAvailable}
      <div class="message warn">
        <strong>{t("federation.remote.unreachable")}</strong>
        <div class="small">
          {zone.remote_last_sync
            ? t("zones.remote.last_state_from", { time: new Date(zone.remote_last_sync).toLocaleString(locale()) })
            : t("zones.remote.last_state")}
        </div>
      </div>
    {:else if zone.missing_since}
      <div class="message error">
        <strong>{t("zones.missing.title")}</strong>
        <div class="small">
          {t("zones.missing.detected")} <TimeAgo value={zone.missing_since} />.
          {t("zones.missing.not_removed")}
        </div>
        <div class="row">
          <button type="button" class="btn primary small" disabled={busy}
                  onclick={() => run(() => restoreZone(zoneId), t("zones.message.restored"))}>
            {t("zones.action.restore")}
          </button>
          <button type="button" class="btn danger small" onclick={() => { deleteOnNodes = true; deleteOpen = true; }}>
            {t("zones.action.complete_deletion")}
          </button>
        </div>
      </div>
    {:else if auth.isAdmin && brokenSecondaries.length > 0}
      <div class="message warn">
        <strong>
          {t("zones.broken_secondaries.title", { count: brokenSecondaries.length, nodes: brokenSecondaries.map((placement) => placement.node_name).join(", ") })}
        </strong>
        <div class="small">
          {t("zones.broken_secondaries.cause")}
        </div>
        <div class="small">
          {t("zones.broken_secondaries.monitoring")}
        </div>
      </div>
    {/if}

    <div class="zone-overview-grid">
      <ZoneSummary {zone} {records} canManage={canEditContent} oneditsoa={() => (soaOpen = true)} />
      <ZoneRegistrationSummary {zoneId} zoneName={zone.name} />
    </div>

    <Tabs {tabs} active={tab} onselect={(id) => router.go(`/zones/${zoneId}/${id}`)} />

    {#if tab === "records"}
      {#if auth.isAdmin && !zone.remote && !primaryPlacement}
        <EmptyState title={t("zones.topology.no_primary")} description={t("zones.topology.no_primary_hint")} />
      {:else}
        <RecordTable
          {records}
          loading={recordsLoading}
          {zoneId}
          zoneName={zone.name}
          onedit={(entry) => { editing = entry; recordModalOpen = true; }}
          ondelete={(entry) => (deletingRecord = entry)}
          oneditvalue={(rrset, content) => { editingTXTValue = { rrset, content }; txtValueModalOpen = true; }}
          ondeletevalue={(rrset, content) => (deletingTXTValue = { rrset, content })}
          oncreate={() => { editing = null; recordModalOpen = true; }}
          onchanged={() => void loadRecords()}
          canManage={canEditContent}
        />
      {/if}

    {:else if tab === "topology"}
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <SortHeader sort={placementSort} key="node" label={t("terms.node")} />
              <SortHeader sort={placementSort} key="role" label={t("users.field.role")} />
              <SortHeader sort={placementSort} key="state" label={t("zones.field.state")} />
              <SortHeader sort={placementSort} key="serial" label={t("terms.serial")} />
              <SortHeader sort={placementSort} key="checked" label={t("zones.field.checked")} />
            </tr>
          </thead>
          <tbody>
            {#each placementSort.apply(zone.placements) as placement (placement.node_id)}
              {@const observed = observedState(placement.observed_state)}
              <tr>
                <td>
                  <div class="cell-primary">{placement.node_name}</div>
                  <div class="cell-sub">{placement.transfer_address ?? ""}</div>
                </td>
                <td><StatusBadge label={placement.role === "primary" ? t("terms.primary") : t("terms.secondary")}
                                 tone={placement.role === "primary" ? "ok" : "neutral"} plain /></td>
                <td><StatusBadge label={observed.label} tone={observed.tone} /></td>
                <td class="mono">{placement.observed_serial || "—"}</td>
                <td>
                  <TimeAgo value={placement.last_observed_at} />
                  {#if placement.role === "secondary"}
                    <div class="cell-sub">
                      {placement.observed_last_check
                        ? t("zones.topology.primary_reached", { time: relativeTime(
                            new Date(placement.observed_last_check * 1000).toISOString()) })
                        : t("zones.topology.primary_never_reached")}
                    </div>
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>



    {:else if tab === "registration"}
      <ZoneRegistrationTab {zoneId} zoneName={zone.name} />

    {:else if tab === "dnssec"}
      <ZoneDnssecTab {zone} onchanged={() => void load()} />

    {:else if tab === "history"}
      <ZoneHistoryTab {zone} />

    {/if}
  </div>

  {#if canManageZone}
    <RecordModal
      bind:open={recordModalOpen}
      zoneId={zoneId}
      zoneName={zone.name}
      rrset={editing}
      existingRecords={records}
      onsaved={() => {
        if (editName && editType) router.go(`/zones/${zoneId}/records`, { replace: true });
        void load();
      }}
    />

    <TXTRecordValueModal
      bind:open={txtValueModalOpen}
      zoneId={zoneId}
      zoneName={zone.name}
      rrset={editingTXTValue?.rrset ?? null}
      content={editingTXTValue?.content ?? ""}
      onsaved={() => {
        editingTXTValue = null;
        void load();
      }}
    />

    <SOAEditModal
      bind:open={soaOpen}
      {zoneId}
      zoneName={zone.name}
      {records}
      onsaved={() => void load()}
    />
  {/if}

  <ConfirmDialog
    open={deletingRecord !== null}
    title={deletingRecord ? t("records.action.delete_named", { name: deletingRecord.relative, type: deletingRecord.type }) : t("records.action.delete")}
    danger
    {busy}
    confirmLabel={t("common.action.delete")}
    facts={deletingRecord ? [
      [t("common.state.will_be_removed"), `${deletingRecord.contents.length} ${deletingRecord.contents.length === 1 ? t("common.field.value") : t("common.field.values")}`],
      [t("terms.zone"), zone.name],
    ] : []}
    onconfirm={confirmRecordDelete}
    oncancel={() => (deletingRecord = null)}
  />

  <ConfirmDialog
    open={deletingTXTValue !== null}
    title={deletingTXTValue ? t("records.txt_delete.title", { name: deletingTXTValue.rrset.relative }) : t("records.txt_delete.action")}
    danger
    {busy}
    confirmLabel={t("records.txt_delete.confirm")}
    facts={deletingTXTValue ? [
      [t("records.txt.value"), deletingTXTValue.content],
      [t("records.txt_delete.other_values"), t("records.txt_delete.others_kept")],
    ] : []}
    onconfirm={confirmTXTValueDelete}
    oncancel={() => (deletingTXTValue = null)}
  />

  <ConfirmDialog
    bind:open={clusterOpen}
    title={t("zones.action.assign_cluster")}
    confirmLabel={t("zones.assign.action")}
    {busy}
    disabled={!selectedCluster || selectedCluster === zone.cluster_id}
    facts={[
      [t("common.field.after"), t("zones.move.fact_after")],
      [t("terms.primary"), t("zones.move.fact_primary")],
      [t("zones.assign.old_copies"), t("zones.assign.old_copies_kept")],
    ]}
    onconfirm={() => {
      clusterOpen = false;
      void run(async () => {
        await moveToCluster(zoneId, selectedCluster);
        return { operation: { message: t("zones.message.assigned") } };
      }, t("zones.message.assigned_short"));
    }}
    oncancel={() => (clusterOpen = false)}
  >
    <div class="field">
      <span class="field-label">{t("terms.cluster")}</span>
      <select bind:value={selectedCluster}>
        {#each clusters as entry (entry.id)}
          <option
            value={entry.id}
            disabled={entry.id !== zone.cluster_id && !!primaryPlacement && entry.primary_node_id !== primaryPlacement.node_id}
          >
            {entry.name}{entry.id === zone.cluster_id
              ? t("zones.move.current_cluster_suffix")
              : (!!primaryPlacement && entry.primary_node_id !== primaryPlacement.node_id ? t("zones.move.other_primary_suffix") : "")}
          </option>
        {/each}
      </select>
    </div>
  </ConfirmDialog>



  <ConfirmDialog
    bind:open={modeOpen}
    title={observedOnly ? t("zones.mode.manage_title", { zone: zone.name }) : t("zones.mode.observe_title", { zone: zone.name })}
    confirmLabel={observedOnly ? t("zones.mode.action_manage") : t("zones.mode.action_observe")}
    {busy}
    facts={observedOnly ? [
      [t("common.field.after"), t("zones.mode.manage_after")],
      [t("zones.mode.right_now"), t("zones.mode.manage_now")],
    ] : [
      [t("common.field.after"), t("zones.mode.observe_after")],
      [t("zones.mode.right_now"), t("zones.mode.observe_now")],
    ]}
    onconfirm={() => {
      const next = observedOnly ? "managed" : "observed";
      modeOpen = false;
      void run(async () => {
        await setManagementMode(zoneId, next);
        return {};
      }, next === "managed" ? t("zones.mode.managed_done") : t("zones.mode.observed_done"));
    }}
    oncancel={() => (modeOpen = false)}
  />

  <RecordTemplateInsertModal
    bind:open={templateInsertOpen}
    {zoneId}
    zoneName={zone.name}
    onapplied={() => void load()}
  />

  <ImportModal
    bind:open={importOpen}
    {zoneId}
    zoneName={zone.name}
    onimported={() => void load()}
  />



  <ConfirmDialog
    bind:open={deleteOpen}
    title={t("common.action.delete_named", { name: zone.name })}
    danger
    {busy}
    confirmLabel={t("common.action.delete")}
    facts={[
      [t("zones.delete.affected_nodes"), zone.placements.map((placement) => placement.node_name).join(", ") || t("common.state.none_lower")],
      [t("common.state.kept"), t("zones.delete.fact_kept")],
    ]}
    onconfirm={confirmDelete}
    oncancel={() => (deleteOpen = false)}
  >
    <label class="checkbox">
      <input type="checkbox" checked={!deleteOnNodes}
             onchange={(event) => (deleteOnNodes = !event.currentTarget.checked)} />
      <span>{t("zones.delete.zoneforge_only")}</span>
    </label>
    <p class="hint">
      {t("zones.delete.zoneforge_only_hint")}
    </p>
  </ConfirmDialog>
{/if}

<style>
  .remote-probe-message { display: flex; align-items: center; gap: .7rem; }
  .inline-spinner { width: .85rem; height: .85rem; border: 2px solid var(--border); border-top-color: var(--accent); border-radius: 999px; animation: zone-detail-spin .8s linear infinite; flex: 0 0 auto; }
  @keyframes zone-detail-spin { to { transform: rotate(360deg); } }
</style>
