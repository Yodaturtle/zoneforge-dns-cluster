<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import SearchField from "$lib/components/SearchField.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { toneRank } from "$lib/table/sort";
  import { t } from "$lib/i18n";
  import type { Cluster, Node, Zone } from "$lib/api/types";
  import { auth } from "$lib/auth/auth.store.svelte";
  import { router } from "$lib/navigation/router.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import { api } from "$lib/api/client";

  import PageHeader from "$lib/components/PageHeader.svelte";
  import StatusBadge from "$lib/components/StatusBadge.svelte";
  import EmptyState from "$lib/components/EmptyState.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import ConfirmDialog from "$lib/components/ConfirmDialog.svelte";
  import ClusterModal from "./ClusterModal.svelte";

  import { nodeState, syncStatus } from "$lib/formatting/status";
  import {
    checkCluster, deleteCluster, getCluster, listNodes, setClusterTSIG, synchroniseCluster,
  } from "./infrastructure.api";
  import type { Operation } from "$lib/api/types";

  interface Props {
    clusterId: string;
  }

  let { clusterId }: Props = $props();

  let cluster = $state<Cluster | null>(null);
  let nodes = $state<Node[]>([]);
  let zones = $state<Zone[]>([]);
  let loading = $state(true);
  let editOpen = $state(false);
  let deleteOpen = $state(false);
  let syncOpen = $state(false);
  let tsigOpen = $state(false);
  let busy = $state(false);
  let tsigKeys = $state<{ id: string; name: string; node_ids: string[] }[]>([]);

  async function load() {
    const [current, nodeList, zoneList, keyList] = await Promise.all([
      getCluster(clusterId),
      listNodes(),
      api.get<{ zones: Zone[] }>("/api/v1/zones"),
      auth.isAdmin
        ? api.get<{ keys: { id: string; name: string; node_ids: string[] }[] }>("/api/v1/tsig-keys").catch(() => ({ keys: [] }))
        : Promise.resolve({ keys: [] }),
    ]);
    tsigKeys = keyList.keys ?? [];

    cluster = current;
    nodes = nodeList;
    zones = (zoneList.zones ?? []).filter((zone) => zone.cluster_id === clusterId);
    loading = false;
  }

  $effect(() => {
    void clusterId;
    void load();
  });

  let zoneFilter = $state("");
  const memberSort = new TableSort<Node>({
    name: (node) => node.name,
    role: (node) => cluster?.primary_node_id !== node.id,
    status: (node) => toneRank(nodeState(node).tone),
  }, "role");
  const zoneSort = new TableSort<Zone>({
    name: (zone) => zone.name,
    sync: (zone) => toneRank(syncStatus(zone).tone),
  }, "name");
  let visibleZones = $derived(zoneSort.apply(zones.filter((zone) =>
    zone.name.toLowerCase().includes(zoneFilter.trim().toLowerCase()))));

  let members = $derived(
    (cluster?.node_ids ?? [])
      .map((id) => nodes.find((node) => node.id === id))
      .filter((node): node is Node => Boolean(node)),
  );

  let tsigKey = $derived(cluster?.tsig_key_id ? tsigKeys.find((key) => key.id === cluster?.tsig_key_id) : undefined);
  let tsigMissingOn = $derived(tsigKey ? members.filter((node) => !tsigKey.node_ids.includes(node.id)) : []);

  function report(operation: Operation | undefined, fallback: string) {
    if (!operation) {
      toasts.ok(fallback);
    } else if (operation.status === "succeeded") {
      toasts.ok(operation.message || fallback);
    } else {
      toasts.warn(operation.message || fallback);
    }
  }

  async function act(action: () => Promise<void>) {
    busy = true;
    try {
      await action();
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("common.error.action_failed"));
    } finally {
      busy = false;
    }
  }

  function runCheck() {
    void act(async () => {
      const result = await checkCluster(clusterId);
      report(result.operation, t("clusters.action.check"));
    });
  }

  function runSync() {
    syncOpen = false;
    void act(async () => {
      const result = await synchroniseCluster(clusterId);
      report(result.operation, t("clusters.sync.done"));
    });
  }

  function toggleTSIG() {
    const enable = !cluster?.tsig_key_id;
    tsigOpen = false;
    void act(async () => {
      const result = await setClusterTSIG(clusterId, { enabled: enable });
      if (result.operation) {
        report(result.operation, t("clusters.tsig.enabled"));
      } else if (result.note) {
        if (enable || (result.problems?.length ?? 0) > 0) {
          toasts.warn(result.note);
        } else {
          toasts.ok(result.note);
        }
      }
    });
  }

  async function confirmDelete() {
    busy = true;
    try {
      await deleteCluster(clusterId);
      toasts.ok(t("clusters.message.deleted"));
      router.go("/infrastructure/clusters");
    } finally {
      busy = false;
    }
  }
</script>

<svelte:head>
  <title>{t("nodes.page_title.cluster", { instance: auth.instance?.instance_name ?? t("app.name"), cluster: cluster?.name ?? t("terms.cluster") })}</title>
</svelte:head>

{#if loading || !cluster}
  <PageHeader title={t("terms.cluster")} back={{ label: t("nav.infrastructure"), href: "/infrastructure/clusters" }} />
  <div class="page-body"><LoadingState what={t("terms.cluster")} rows={3} /></div>
{:else}
  <PageHeader
    title={cluster.name}
    subtitle={cluster.description || t("clusters.summary", { nodes: members.length, zones: zones.length })}
    back={{ label: t("nav.infrastructure"), href: "/infrastructure/clusters" }}
  >
    {#snippet actions()}
      {#if auth.isAdmin}
        <button type="button" class="btn secondary" disabled={busy} onclick={runCheck}>{t("clusters.action.check")}</button>
        <button type="button" class="btn secondary" disabled={busy || !cluster?.primary_node_id} onclick={() => (syncOpen = true)}>{t("clusters.action.synchronise")}</button>
        <button type="button" class="btn secondary" onclick={() => (editOpen = true)}>{t("common.action.edit")}</button>
        <button type="button" class="btn danger" disabled={zones.length > 0} title={zones.length > 0 ? t("clusters.delete.reassign_zones_first") : undefined} onclick={() => (deleteOpen = true)}>{t("common.action.delete")}</button>
      {/if}
    {/snippet}
  </PageHeader>

  <div class="page-body">
    <section class="section">
      <div class="section-head"><h2>{t("terms.nodes")}</h2></div>
      {#if members.length === 0}
        <EmptyState title={t("clusters.empty_nodes")} />
      {:else}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <SortHeader sort={memberSort} key="name" label={t("terms.node")} />
                <SortHeader sort={memberSort} key="role" label={t("users.field.role")} />
                <SortHeader sort={memberSort} key="status" label={t("common.field.status")} />
              </tr>
            </thead>
            <tbody>
              {#each memberSort.apply(members) as node (node.id)}
                {@const status = nodeState(node)}
                <tr class="clickable" onclick={() => router.go(`/infrastructure/nodes/${node.id}`)}>
                  <td class="cell-primary">{node.name}</td>
                  <td>
                    <StatusBadge
                      label={cluster.primary_node_id === node.id ? t("terms.primary") : t("terms.secondary")}
                      tone={cluster.primary_node_id === node.id ? "ok" : "neutral"}
                      plain
                    />
                  </td>
                  <td><StatusBadge label={status.label} tone={status.tone} /></td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>

    {#if auth.isAdmin}
      <section class="section">
        <div class="section-head">
          <div>
            <h2>{t("tsig.title")}</h2>
            <p class="section-description">{t("clusters.tsig.section_hint")}</p>
          </div>
          <button type="button" class={cluster.tsig_key_id ? "btn secondary small push-right" : "btn primary small push-right"}
                  disabled={busy || (!cluster.tsig_key_id && !cluster.primary_node_id)}
                  onclick={() => (tsigOpen = true)}>
            {cluster.tsig_key_id ? t("clusters.tsig.action_disable") : t("clusters.tsig.action_enable")}
          </button>
        </div>
        <div class="card">
          <dl class="detail-list">
            <div>
              <dt>{t("common.field.status")}</dt>
              <dd>
                <StatusBadge
                  label={cluster.tsig_key_id ? t("clusters.tsig.state_on") : t("clusters.tsig.state_off")}
                  tone={cluster.tsig_key_id ? (tsigMissingOn.length > 0 ? "warn" : "ok") : "neutral"}
                />
              </dd>
            </div>
            {#if cluster.tsig_key_id}
              <div><dt>{t("tsig.field.key")}</dt><dd class="mono">{tsigKey?.name ?? "—"}</dd></div>
              {#if tsigMissingOn.length > 0}
                <div><dt>{t("tsig.field.installed_on")}</dt><dd>{t("tsig.field.missing_on", { nodes: tsigMissingOn.map((node) => node.name).join(", ") })}</dd></div>
              {/if}
            {/if}
          </dl>
        </div>
      </section>
    {/if}

    <section class="section">
      <div class="section-head"><h2>{t("terms.zones")}</h2></div>
      {#if zones.length === 0}
        <EmptyState title={t("clusters.empty_zones")} />
      {:else}
        <SearchField bind:value={zoneFilter} placeholder={t("zones.search.placeholder")}
                     count={t("common.count_of", { shown: visibleZones.length, total: zones.length })} />
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <SortHeader sort={zoneSort} key="name" label={t("terms.zone")} />
                <SortHeader sort={zoneSort} key="sync" label={t("terms.synchronisation")} />
              </tr>
            </thead>
            <tbody>
              {#each visibleZones as zone (zone.id)}
                {@const sync = syncStatus(zone)}
                <tr class="clickable" onclick={() => router.go(`/zones/${zone.id}`)}>
                  <td class="cell-primary">{zone.name}</td>
                  <td><StatusBadge label={sync.label} tone={sync.tone} /></td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>
  </div>

  <ClusterModal bind:open={editOpen} {cluster} {nodes} onsaved={() => void load()} />

  <ConfirmDialog
    bind:open={syncOpen}
    title={t("clusters.sync.confirm_title", { name: cluster.name })}
    confirmLabel={t("clusters.action.synchronise")}
    {busy}
    facts={[
      [t("clusters.sync.fact_repairs_label"), t("clusters.sync.fact_repairs")],
      [t("common.state.unchanged_plural"), t("clusters.sync.fact_unchanged")],
    ]}
    onconfirm={runSync}
    oncancel={() => (syncOpen = false)}
  />

  <ConfirmDialog
    bind:open={tsigOpen}
    title={cluster.tsig_key_id ? t("clusters.tsig.disable_title") : t("clusters.tsig.enable_title")}
    confirmLabel={cluster.tsig_key_id ? t("clusters.tsig.action_disable") : t("clusters.tsig.action_enable")}
    {busy}
    facts={cluster.tsig_key_id ? [
      [t("terms.zones"), t("clusters.tsig.disable_fact_zones")],
      [t("common.state.unchanged_plural"), t("clusters.tsig.disable_fact_keys")],
    ] : [
      [t("tsig.field.key"), t("clusters.tsig.enable_fact_key", { name: cluster.name.toLowerCase() })],
      [t("common.field.after"), t("clusters.tsig.enable_fact_after")],
    ]}
    onconfirm={toggleTSIG}
    oncancel={() => (tsigOpen = false)}
  />

  <ConfirmDialog
    bind:open={deleteOpen}
    title={t("clusters.delete.title", { name: cluster.name })}
    danger
    {busy}
    confirmLabel={t("common.action.delete")}
    facts={[
      [t("common.state.will_be_deleted"), t("clusters.delete.fact_deleted")],
      [t("common.field.prerequisite"), t("clusters.delete.fact_prerequisite")],
      [t("common.state.unchanged_plural"), t("clusters.delete.fact_unchanged")],
    ]}
    onconfirm={confirmDelete}
    oncancel={() => (deleteOpen = false)}
  />
{/if}
