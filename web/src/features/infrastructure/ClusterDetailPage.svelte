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
  import { deleteCluster, getCluster, listNodes } from "./infrastructure.api";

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
  let busy = $state(false);

  async function load() {
    const [current, nodeList, zoneList] = await Promise.all([
      getCluster(clusterId),
      listNodes(),
      api.get<{ zones: Zone[] }>("/api/v1/zones"),
    ]);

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
