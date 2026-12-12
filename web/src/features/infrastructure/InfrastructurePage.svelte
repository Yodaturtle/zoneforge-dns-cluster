<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { toneRank } from "$lib/table/sort";
  import { t } from "$lib/i18n";
  import { onMount } from "svelte";
  import type { Cluster, Node } from "$lib/api/types";
  import { autoRefresh } from "$lib/stores/autorefresh.svelte";
  import { router } from "$lib/navigation/router.svelte";
  import { auth } from "$lib/auth/auth.store.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";

  import PageHeader from "$lib/components/PageHeader.svelte";
  import SearchField from "$lib/components/SearchField.svelte";
  import Tabs from "$lib/components/Tabs.svelte";
  import StatusBadge from "$lib/components/StatusBadge.svelte";
  import TimeAgo from "$lib/components/TimeAgo.svelte";
  import EmptyState from "$lib/components/EmptyState.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import NodeModal from "./NodeModal.svelte";
  import ClusterModal from "./ClusterModal.svelte";
  import TsigPanel from "./TsigPanel.svelte";
  import CertificatesTab from "./CertificatesTab.svelte";

  import { nodeState, nodeStatus } from "$lib/formatting/status";
  import {
    checkCluster, listClusters, listNodes, listRemoteInfrastructure, refreshRemoteInfrastructure, selftest,
  } from "./infrastructure.api";

  interface Props {
    tab: string;
  }

  let { tab }: Props = $props();

  let nodes = $state<Node[]>([]);
  let clusters = $state<Cluster[]>([]);
  let loading = $state(true);
  let loadError = $state("");
  let pageController: AbortController | null = null;
  let remoteLoading = $state(false);
  let remoteNodes = $state<Node[]>([]);
  let remoteClusters = $state<Cluster[]>([]);
  let nodeModalOpen = $state(false);
  let editingNode = $state<Node | null>(null);
  let clusterModalOpen = $state(false);
  let editingCluster = $state<Cluster | null>(null);
  let testing = $state<string | null>(null);
  let checking = $state<string | null>(null);
  let filter = $state("");

  const secondaryNames = (list: Node[], primaryId: string | null | undefined) =>
    list.filter((node) => node.id !== primaryId).map((node) => node.name).join(", ");

  const nodeSort = new TableSort<Node>({
    name: (node) => node.name,
    status: (node) => toneRank(nodeState(node).tone),
    version: (node) => node.pdns_version ?? node.version,
    cluster: (node) => clusterOf(node),
    transfer: (node) => node.transfer_address,
    checked: (node) => node.last_checked_at,
  }, "", ["checked"]);
  const clusterSort = new TableSort<Cluster>({
    name: (cluster) => cluster.name,
    primary: (cluster) => members(cluster).find((node) => node.id === cluster.primary_node_id)?.name,
    secondaries: (cluster) => secondaryNames(members(cluster), cluster.primary_node_id),
    nameservers: (cluster) => cluster.default_nameservers.split("\n").filter(Boolean).join(", "),
  });
  const remoteNodeSort = new TableSort<Node>({
    name: (node) => node.name,
    instance: (node) => node.remote_instance_name,
    status: (node) => toneRank(remoteNodeView(node).tone),
    version: (node) => node.pdns_version ?? node.version,
    cluster: (node) => node.cluster_name,
    synced: (node) => node.remote_last_sync,
  }, "", ["synced"]);
  const remoteClusterSort = new TableSort<Cluster>({
    name: (cluster) => cluster.name,
    instance: (cluster) => cluster.remote_instance_name,
    primary: (cluster) => remoteMembers(cluster).find((node) => node.id === cluster.primary_node_id)?.name,
    secondaries: (cluster) => secondaryNames(remoteMembers(cluster), cluster.primary_node_id),
    status: (cluster) => toneRank(remoteClusterView(cluster).tone),
    synced: (cluster) => cluster.remote_last_sync,
  }, "", ["synced"]);

  // Filtered on the client: the lists are loaded anyway, and one request per
  // keystroke would be wasteful.
  let visibleNodes = $derived.by(() => {
    const needle = filter.trim().toLowerCase();
    if (!needle) return nodeSort.apply(nodes);

    return nodeSort.apply(nodes.filter((node) =>
      node.name.toLowerCase().includes(needle)
      || node.api_url.toLowerCase().includes(needle)
      || (node.transfer_address ?? "").includes(needle)
      || clusterOf(node).toLowerCase().includes(needle)));
  });

  let visibleClusters = $derived.by(() => {
    const needle = filter.trim().toLowerCase();
    if (!needle) return clusterSort.apply(clusters);

    return clusterSort.apply(clusters.filter((cluster) =>
      cluster.name.toLowerCase().includes(needle)
      || (cluster.description ?? "").toLowerCase().includes(needle)
      || members(cluster).some((node) => node.name.toLowerCase().includes(needle))));
  });

  let visibleRemoteNodes = $derived.by(() => {
    const needle = filter.trim().toLowerCase();
    if (!needle) return remoteNodeSort.apply(remoteNodes);
    return remoteNodeSort.apply(remoteNodes.filter((node) =>
      node.name.toLowerCase().includes(needle)
      || (node.remote_instance_name ?? "").toLowerCase().includes(needle)
      || node.api_url.toLowerCase().includes(needle)));
  });

  let visibleRemoteClusters = $derived.by(() => {
    const needle = filter.trim().toLowerCase();
    if (!needle) return remoteClusterSort.apply(remoteClusters);
    return remoteClusterSort.apply(remoteClusters.filter((cluster) =>
      cluster.name.toLowerCase().includes(needle)
      || (cluster.remote_instance_name ?? "").toLowerCase().includes(needle)
      || (cluster.description ?? "").toLowerCase().includes(needle)));
  });

  async function loadRemote() {
    if (!auth.isAdmin || remoteLoading) return;
    remoteLoading = true;
    try {
      const cached = await listRemoteInfrastructure();
      remoteNodes = cached.nodes;
      remoteClusters = cached.clusters;
      const refreshed = await refreshRemoteInfrastructure();
      remoteNodes = refreshed.nodes;
      remoteClusters = refreshed.clusters;
    } catch {
      // Cached rows remain visible and are retried by the background refresh.
    } finally {
      remoteLoading = false;
    }
  }

  function isAbortError(error: unknown): boolean {
    return error instanceof DOMException && error.name === "AbortError";
  }

  async function load(showLoading = true) {
    pageController?.abort();
    const controller = new AbortController();
    pageController = controller;
    if (showLoading && nodes.length === 0 && clusters.length === 0) loading = true;
    loadError = "";
    let loaded = false;

    try {
      [nodes, clusters] = await Promise.all([
        listNodes(controller.signal),
        listClusters(controller.signal),
      ]);
      loaded = true;
    } catch (error) {
      if (isAbortError(error) || controller.signal.aborted) return;
      loadError = error instanceof Error ? error.message : t("infrastructure.error.load_failed");
    } finally {
      if (pageController === controller && !controller.signal.aborted) loading = false;
    }

    if (loaded && !controller.signal.aborted) void loadRemote();
  }

  onMount(() => {
    void load(true);
    return () => pageController?.abort();
  });

  // Without this interval the state would stay at the time of the page load,
  // although Zoneforge has long checked again in the background. The interval
  // updates the states only, without touching the loading state.
  autoRefresh(() => void refreshState(), {
    pending: () => nodes.some((node) => node.status !== "healthy"),
  });

  async function refreshState() {
    try {
      [nodes, clusters] = await Promise.all([listNodes(), listClusters()]);
      void loadRemote();
    } catch {
      // Again at the next tick.
    }
  }

  function clusterOf(node: Node): string {
    return clusters.find((cluster) => cluster.node_ids.includes(node.id))?.name ?? "—";
  }

  function roleOf(node: Node): string | null {
    const cluster = clusters.find((entry) => entry.node_ids.includes(node.id));
    if (!cluster) return null;
    return cluster.primary_node_id === node.id ? t("terms.primary") : t("terms.secondary");
  }

  async function test(node: Node) {
    testing = node.id;
    try {
      const result = await selftest(node.id);
      if (result.selftest.ok) {
        toasts.ok(result.selftest.message);
      } else {
        toasts.error(result.selftest.message);
      }
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("nodes.error.test_failed"));
    } finally {
      testing = null;
    }
  }

  function members(cluster: Cluster): Node[] {
    return cluster.node_ids
      .map((id) => nodes.find((node) => node.id === id))
      .filter((node): node is Node => Boolean(node));
  }

  function remoteMembers(cluster: Cluster): Node[] {
    return cluster.node_ids
      .map((id) => remoteNodes.find((node) => node.id === id))
      .filter((node): node is Node => Boolean(node));
  }

  function remoteNodeView(node: Node) {
    if (remoteLoading) return { label: t("common.state.checking"), tone: "warn" as const };
    if (node.remote_available === false || node.remote_stale) return { label: t("common.state.unknown_status"), tone: "warn" as const };
    return nodeStatus(node.status);
  }

  function remoteClusterView(cluster: Cluster): { label: string; tone: "ok" | "warn"; title?: string } {
    if (remoteLoading || cluster.remote_available === false || cluster.remote_stale) {
      return {
        label: t("common.state.unknown_status"),
        tone: "warn",
        title: t("federation.remote.unreliable"),
      };
    }
    const list = remoteMembers(cluster);
    const complete = cluster.node_ids.length > 0 && list.length === cluster.node_ids.length;
    if (!complete) {
      return {
        label: t("common.state.unknown_status"),
        tone: "warn",
        title: t("infrastructure.remote.cluster_not_assessable"),
      };
    }
    const healthy = list.every((node) =>
      node.status === "healthy" && node.remote_available !== false && !node.remote_stale);
    return healthy
      ? { label: t("common.state.healthy"), tone: "ok" }
      : { label: t("common.state.impaired"), tone: "warn", title: t("infrastructure.remote.node_unhealthy") };
  }

  let tabs = $derived([
    { id: "nodes", label: t("terms.nodes"), count: nodes.length },
    { id: "clusters", label: t("terms.clusters"), count: clusters.length },
    ...(auth.isAdmin ? [{ id: "certificates", label: t("infrastructure.tab.api_security") }] : []),
  ]);
</script>

<PageHeader title={t("nav.infrastructure")} />

<div class="page-body">
  <Tabs {tabs} active={tab} onselect={(id) => router.go(`/infrastructure/${id}`)} />

  {#if tab !== "certificates"}
    <SearchField bind:value={filter}
               placeholder={tab === "nodes" ? t("nodes.search") : t("clusters.search")}
               count={tab === "nodes"
          ? t("infrastructure.count.nodes", { shown: visibleNodes.length, total: nodes.length, remote: visibleRemoteNodes.length })
          : t("infrastructure.count.clusters", { shown: visibleClusters.length, total: clusters.length, remote: visibleRemoteClusters.length })} />
    {#if auth.isAdmin}
      <div class="list-primary-action">
        {#if tab === "nodes"}
          <button type="button" class="btn primary" onclick={() => { editingNode = null; nodeModalOpen = true; }}>{t("nodes.action.add")}</button>
        {:else}
          <button type="button" class="btn primary" onclick={() => { editingCluster = null; clusterModalOpen = true; }}>{t("clusters.action.create")}</button>
        {/if}
      </div>
    {/if}
  {/if}

  {#if loading}
    <LoadingState what={t("infrastructure.title")} rows={4} />
  {:else if loadError && nodes.length === 0 && clusters.length === 0}
    <div class="message critical infrastructure-load-error">
      <strong>{t("infrastructure.error.load_failed")}</strong>
      <span>{loadError}</span>
      <button type="button" class="btn secondary small" onclick={() => void load(true)}>{t("common.action.retry")}</button>
    </div>
  {:else if tab === "certificates"}
    <CertificatesTab {nodes} />

  {:else if tab === "nodes"}
    {#if nodes.length === 0}
      <EmptyState
        title={t("nodes.empty")}
        description={t("nodes.empty_hint")}
      >
        {#snippet actions()}
          {#if auth.isAdmin}
            <button type="button" class="btn primary"
                    onclick={() => { editingNode = null; nodeModalOpen = true; }}>
              {t("nodes.action.add")}
            </button>
          {/if}
        {/snippet}
      </EmptyState>
    {:else}
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <SortHeader sort={nodeSort} key="name" label={t("terms.node")} />
              <SortHeader sort={nodeSort} key="status" label={t("common.field.status")} />
              <SortHeader sort={nodeSort} key="version" label={t("terms.powerdns")} class="secondary" />
              <SortHeader sort={nodeSort} key="cluster" label={t("terms.cluster")} />
              <SortHeader sort={nodeSort} key="transfer" label={t("nodes.field.transfer_address")} class="secondary" />
              <SortHeader sort={nodeSort} key="checked" label={t("common.field.last_check")} class="secondary" />
              <th class="right"></th>
            </tr>
          </thead>
          <tbody>
            {#each visibleNodes as node (node.id)}
              {@const status = nodeState(node)}
              {@const role = roleOf(node)}
              <tr class="clickable" onclick={() => router.go(`/infrastructure/nodes/${node.id}`)}>
                <td>
                  <div class="cell-primary">{node.name}</div>
                  <div class="cell-sub">{node.api_url}</div>
                </td>
                <td>
                  <StatusBadge label={status.label} tone={status.tone} title={node.status_message} />
                </td>
                <td class="secondary mono">{node.pdns_version ?? node.version ?? "—"}</td>
                <td>
                  <div>{clusterOf(node)}</div>
                  {#if role}<div class="cell-sub">{role}</div>{/if}
                </td>
                <td class="secondary mono">{node.transfer_address || "—"}</td>
                <td class="secondary"><TimeAgo value={node.last_checked_at} /></td>
                <td class="right">
                  {#if auth.isAdmin}
                    <button type="button" class="btn secondary small"
                            onclick={(event) => { event.stopPropagation(); editingNode = node; nodeModalOpen = true; }}>
                      {t("common.action.edit")}
                    </button>
                    <button
                      type="button"
                      class="btn secondary small"
                      disabled={testing === node.id}
                      onclick={(event) => { event.stopPropagation(); void test(node); }}
                    >
                      {testing === node.id ? "…" : t("common.action.test")}
                    </button>
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>

      {#if auth.isAdmin}
        <TsigPanel {nodes} />
      {/if}
    {/if}

    {#if auth.isAdmin}
      <section class="section remote-infrastructure-section">
        <div class="section-head">
          <div><h2>{t("infrastructure.remote.nodes")}</h2><p class="section-description">{t("infrastructure.remote.nodes_subtitle")}</p></div>
          {#if remoteLoading}<span class="remote-loading"><span class="inline-spinner"></span> {t("common.state.checking")}</span>{/if}
        </div>
        {#if visibleRemoteNodes.length === 0}
          <div class="card remote-empty">{remoteLoading ? t("infrastructure.remote.nodes_loading") : t("infrastructure.remote.nodes_empty")}</div>
        {:else}
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <SortHeader sort={remoteNodeSort} key="name" label={t("terms.node")} />
                  <SortHeader sort={remoteNodeSort} key="instance" label={t("federation.field.instance")} />
                  <SortHeader sort={remoteNodeSort} key="status" label={t("common.field.status")} />
                  <SortHeader sort={remoteNodeSort} key="version" label={t("terms.powerdns")} />
                  <SortHeader sort={remoteNodeSort} key="cluster" label={t("terms.cluster")} />
                  <SortHeader sort={remoteNodeSort} key="synced" label={t("infrastructure.remote.last_state")} />
                </tr>
              </thead>
              <tbody>
                {#each visibleRemoteNodes as remoteNode (remoteNode.id)}
                  {@const remoteStatus = remoteNodeView(remoteNode)}
                  <tr>
                    <td><div class="cell-primary">{remoteNode.name}</div><div class="cell-sub mono">{remoteNode.api_url}</div></td>
                    <td>{remoteNode.remote_instance_name ?? t("federation.remote_instance")}</td>
                    <td><StatusBadge label={remoteStatus.label} tone={remoteStatus.tone} title={remoteNode.remote_available === false ? t("federation.remote.unreachable") : remoteNode.status_message} /></td>
                    <td class="mono">{remoteNode.pdns_version ?? remoteNode.version ?? "—"}</td>
                    <td>{remoteNode.cluster_name || "—"}</td>
                    <td><TimeAgo value={remoteNode.remote_last_sync} /></td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </section>
    {/if}

  {:else}
    {#if clusters.length === 0}
      <EmptyState
        title={t("clusters.empty")}
        description={t("clusters.empty_hint")}
      >
        {#snippet actions()}
          {#if auth.isAdmin}
            <button type="button" class="btn primary"
                    onclick={() => { editingCluster = null; clusterModalOpen = true; }}>
              {t("clusters.action.create")}
            </button>
          {/if}
        {/snippet}
      </EmptyState>
    {:else}
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <SortHeader sort={clusterSort} key="name" label={t("terms.cluster")} />
              <SortHeader sort={clusterSort} key="primary" label={t("terms.primary")} />
              <SortHeader sort={clusterSort} key="secondaries" label={t("terms.secondaries")} />
              <SortHeader sort={clusterSort} key="nameservers" label={t("terms.nameserver")} class="secondary" />
              <th class="right"></th>
            </tr>
          </thead>
          <tbody>
            {#each visibleClusters as cluster (cluster.id)}
              {@const list = members(cluster)}
              {@const primary = list.find((node) => node.id === cluster.primary_node_id)}
              <tr class="clickable" onclick={() => router.go(`/infrastructure/clusters/${cluster.id}`)}>
                <td>
                  <div class="cell-primary">{cluster.name}</div>
                  {#if cluster.description}
                    <div class="cell-sub">{cluster.description}</div>
                  {/if}
                </td>
                <td>
                  {#if primary}
                    {primary.name}
                  {:else}
                    <StatusBadge label={t("common.state.not_set")} tone="warn" />
                  {/if}
                </td>
                <td>
                  {list.filter((node) => node.id !== cluster.primary_node_id)
                        .map((node) => node.name).join(", ") || "—"}
                </td>
                <td class="secondary cell-sub">
                  {cluster.default_nameservers.split("\n").filter(Boolean).join(", ") || t("common.state.none_lower")}
                </td>
                <td class="right">
                  {#if auth.isAdmin}
                    <button type="button" class="btn secondary small"
                            disabled={checking === cluster.id}
                            onclick={async (event) => {
                              event.stopPropagation();
                              checking = cluster.id;
                              try {
                                const result = await checkCluster(cluster.id);
                                toasts.ok(result.operation.message);
                                await load();
                              } catch (error) {
                                toasts.error(error instanceof Error
                                  ? error.message : t("common.error.check_failed"));
                              } finally {
                                checking = null;
                              }
                            }}>
                      {checking === cluster.id ? "…" : t("clusters.action.check")}
                    </button>
                    <button type="button" class="btn secondary small"
                            onclick={(event) => { event.stopPropagation(); editingCluster = cluster; clusterModalOpen = true; }}>
                      {t("common.action.edit")}
                    </button>
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}

    {#if auth.isAdmin}
      <section class="section remote-infrastructure-section">
        <div class="section-head">
          <div><h2>{t("infrastructure.remote.clusters")}</h2><p class="section-description">{t("infrastructure.remote.clusters_subtitle")}</p></div>
          {#if remoteLoading}<span class="remote-loading"><span class="inline-spinner"></span> {t("common.state.checking")}</span>{/if}
        </div>
        {#if visibleRemoteClusters.length === 0}
          <div class="card remote-empty">{remoteLoading ? t("infrastructure.remote.clusters_loading") : t("infrastructure.remote.clusters_empty")}</div>
        {:else}
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <SortHeader sort={remoteClusterSort} key="name" label={t("terms.cluster")} />
                  <SortHeader sort={remoteClusterSort} key="instance" label={t("federation.field.instance")} />
                  <SortHeader sort={remoteClusterSort} key="primary" label={t("terms.primary")} />
                  <SortHeader sort={remoteClusterSort} key="secondaries" label={t("terms.secondaries")} />
                  <SortHeader sort={remoteClusterSort} key="status" label={t("common.field.status")} />
                  <SortHeader sort={remoteClusterSort} key="synced" label={t("infrastructure.remote.last_state")} />
                </tr>
              </thead>
              <tbody>
                {#each visibleRemoteClusters as remoteCluster (remoteCluster.id)}
                  {@const list = remoteMembers(remoteCluster)}
                  {@const primary = list.find((node) => node.id === remoteCluster.primary_node_id)}
                  {@const clusterStatus = remoteClusterView(remoteCluster)}
                  <tr>
                    <td><div class="cell-primary">{remoteCluster.name}</div>{#if remoteCluster.description}<div class="cell-sub">{remoteCluster.description}</div>{/if}</td>
                    <td>{remoteCluster.remote_instance_name ?? t("federation.remote_instance")}</td>
                    <td>{primary?.name ?? "—"}</td>
                    <td>{list.filter((node) => node.id !== remoteCluster.primary_node_id).map((node) => node.name).join(", ") || "—"}</td>
                    <td><StatusBadge label={clusterStatus.label} tone={clusterStatus.tone} title={clusterStatus.title} /></td>
                    <td><TimeAgo value={remoteCluster.remote_last_sync} /></td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </section>
    {/if}
  {/if}
</div>

<NodeModal bind:open={nodeModalOpen} node={editingNode} {nodes} onsaved={() => void load()} />
<ClusterModal
  bind:open={clusterModalOpen}
  cluster={editingCluster}
  {nodes}
  onsaved={() => void load()}
/>

<style>
  .infrastructure-load-error { display: flex; align-items: center; gap: .75rem; flex-wrap: wrap; }
  .infrastructure-load-error span { flex: 1 1 24rem; }
  .remote-infrastructure-section { margin-top: 2rem; }
  .remote-loading { display: inline-flex; align-items: center; gap: .45rem; color: var(--text-muted); font-size: .82rem; }
  .remote-empty { color: var(--text-muted); }
  .inline-spinner { width: .75rem; height: .75rem; border: 2px solid var(--border); border-top-color: var(--accent); border-radius: 999px; animation: infrastructure-spin .8s linear infinite; flex: 0 0 auto; }
  @keyframes infrastructure-spin { to { transform: rotate(360deg); } }
</style>
