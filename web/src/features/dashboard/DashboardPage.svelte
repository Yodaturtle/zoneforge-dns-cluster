<script lang="ts">
  import { t, locale } from "$lib/i18n";
  import { onMount } from "svelte";
  import { api } from "$lib/api/client";
  import { autoRefresh } from "$lib/stores/autorefresh.svelte";
  import type {
    Cluster, DashboardData, DashboardNode, MetricBucket, Node, NodeMetrics,
    PowerDNSTrafficBucket, Zone,
  } from "$lib/api/types";
  import { router } from "$lib/navigation/router.svelte";
  import { auth } from "$lib/auth/auth.store.svelte";
  import { federationApi, type FederationConnection } from "$features/federation/federation.api";

  import PageHeader from "$lib/components/PageHeader.svelte";
  import MetricCard from "$lib/components/MetricCard.svelte";
  import StatusBadge from "$lib/components/StatusBadge.svelte";
  import HealthSparkline from "$lib/components/HealthSparkline.svelte";
  import TimeAgo from "$lib/components/TimeAgo.svelte";
  import RatioChart from "$lib/components/RatioChart.svelte";
  import QueryTrafficChart from "$lib/components/QueryTrafficChart.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import { nodeState, syncStatus } from "$lib/formatting/status";
  import { exactTime, formatDay, longDuration } from "$lib/formatting/date";

  interface NodePowerDNSStats {
    subject_id: string;
    subject_name: string;
    available: boolean;
    error?: string;
    udp_queries: number;
    tcp_queries: number;
    servfail_packets: number;
    timedout_packets: number;
    latency_us: number;
    packetcache_hit: number;
    packetcache_miss: number;
    query_cache_hit: number;
    query_cache_miss: number;
  }

  interface MetricsResponse {
    available: boolean;
    node_series: MetricBucket[];
    traffic_series: PowerDNSTrafficBucket[];
    zone_series: MetricBucket[];
    nodes: NodeMetrics[];
    powerdns_stats: NodePowerDNSStats[];
  }

  interface Problem {
    severity: "critical" | "warning";
    title: string;
    detail: string;
    href: string;
  }

  let dashboard = $state<DashboardData | null>(null);
  let metrics = $state<MetricsResponse | null>(null);
  let nodes = $state<Node[]>([]);
  let dashboardNodes = $state<DashboardNode[]>([]);
  let clusters = $state<Cluster[]>([]);
  let zones = $state<Zone[]>([]);
  let remoteConnections = $state<FederationConnection[]>([]);
  let remoteNodes = $state<Node[]>([]);
  let remoteClusters = $state<Cluster[]>([]);
  let loading = $state(true);
  let loadError = $state("");
  let pageController: AbortController | null = null;
  let remoteLoading = $state(false);
  let metricsLoading = $state(false);
  let hours = $state(24);

  function number(value: number): string {
    return new Intl.NumberFormat(locale()).format(value ?? 0);
  }

  function hitRate(hit: number, miss: number): string {
    const total = (hit ?? 0) + (miss ?? 0);
    if (total <= 0) return "—";
    return `${Math.round(((hit ?? 0) / total) * 100)} %`;
  }

  async function loadMetrics() {
    if (metricsLoading) return;
    metricsLoading = true;
    try {
      metrics = await api.get<MetricsResponse>(`/api/v1/metrics?hours=${hours}`, { timeoutMs: 10_000 });
    } catch {
      // Keep the last successful sample visible. A temporary metrics error is
      // different from having no history at all.
    } finally {
      metricsLoading = false;
    }
  }

  async function loadRemote() {
    if (remoteLoading) return;
    remoteLoading = true;
    try {
      // Administrators additionally get the connection and topology views.
      // Zone-scoped users never receive those administrative details, but the
      // same background zone refresh can still update remote zones they are
      // explicitly allowed to see.
      if (auth.isAdmin) {
        const [connections, targets] = await Promise.all([
          federationApi.connections(),
          api.get<{ clusters: Cluster[]; nodes: Node[] }>("/api/v1/zones/placement-targets"),
        ]);
        remoteConnections = connections;
        remoteClusters = (targets.clusters ?? []).filter((entry) => entry.remote === true);
        remoteNodes = (targets.nodes ?? []).filter((entry) => entry.remote === true);
      }

      const liveZones = await api.get<{ zones: Zone[] }>("/api/v1/zones?refresh_remote=1");
      zones = liveZones.zones ?? zones;

      if (auth.isAdmin) {
        const [refreshedConnections, refreshedTargets] = await Promise.all([
          federationApi.connections(),
          api.get<{ clusters: Cluster[]; nodes: Node[] }>("/api/v1/zones/placement-targets"),
        ]);
        remoteConnections = refreshedConnections;
        remoteClusters = (refreshedTargets.clusters ?? []).filter((entry) => entry.remote === true);
        remoteNodes = (refreshedTargets.nodes ?? []).filter((entry) => entry.remote === true);
      }
    } catch {
      // Local dashboard data stays usable. Cached remote data remains visible.
      if (auth.isAdmin) {
        try { remoteConnections = await federationApi.connections(); } catch { /* retry later */ }
      }
    } finally {
      remoteLoading = false;
    }
  }

  function isAbortError(error: unknown): boolean {
    return error instanceof DOMException && error.name === "AbortError";
  }

  function restartLoad(showLoading = true) {
    pageController?.abort();
    const controller = new AbortController();
    pageController = controller;
    void load(showLoading, controller.signal);
  }

  async function load(showLoading: boolean, signal: AbortSignal) {
    if (showLoading && !dashboard) loading = true;
    loadError = "";
    let loaded = false;

    try {
      const [dash, zoneList] = await Promise.all([
        api.get<DashboardData>("/api/v1/dashboard", { timeoutMs: 10_000, signal }),
        api.get<{ zones: Zone[] }>("/api/v1/zones", { timeoutMs: 10_000, signal }),
      ]);

      if (signal.aborted) return;
      dashboard = dash;
      zones = zoneList.zones ?? [];
      dashboardNodes = dash.nodes ?? [];

      if (auth.isAdmin) {
        const [nodeList, clusterList] = await Promise.all([
          api.get<{ nodes: Node[] }>("/api/v1/nodes", { timeoutMs: 10_000, signal }),
          api.get<{ clusters: Cluster[] }>("/api/v1/clusters", { timeoutMs: 10_000, signal }),
        ]);
        if (signal.aborted) return;
        nodes = nodeList.nodes ?? [];
        clusters = clusterList.clusters ?? [];
      } else {
        nodes = [];
        clusters = [];
      }
      loaded = true;
    } catch (error) {
      if (isAbortError(error) || signal.aborted) return;
      loadError = error instanceof Error ? error.message : t("dashboard.error.load_failed");
    } finally {
      if (!signal.aborted) loading = false;
    }

    if (loaded && !signal.aborted) {
      void loadMetrics();
      void loadRemote();
    }
  }

  onMount(() => {
    restartLoad(true);
    return () => pageController?.abort();
  });

  // Refresh requests replace any older dashboard request so a stale request
  // cannot keep the page in a pending state after navigation or a retry.
  autoRefresh(() => restartLoad(false), {
    pending: () => zones.some((zone) => !zone.remote && syncStatus(zone).tone !== "ok"),
  });

  // The same calculation as in the zone list, not the number from the server.
  // Two different sources for the same statement once showed "2 / 2 in sync"
  // and "1 / 2" one line apart.
  let localZones = $derived(zones.filter((zone) => zone.remote !== true));
  let zonesInSync = $derived(
    localZones.filter((zone) => syncStatus(zone).tone === "ok").length);

  // A cluster counts as healthy when all its nodes are reachable and all its
  // zones are where they belong.
  let clusterHealth = $derived.by(() =>
    clusters.map((cluster) => {
      const members = cluster.node_ids
        .map((id) => nodes.find((node) => node.id === id))
        .filter((node): node is Node => Boolean(node));

      const reachable = members.filter((node) => node.status === "healthy").length;
      const clusterZones = localZones.filter((zone) => zone.cluster_id === cluster.id);
      const synced = clusterZones.filter((zone) => syncStatus(zone).tone === "ok").length;

      const healthy = reachable === members.length && synced === clusterZones.length
        && members.length > 0;

      return {
        cluster,
        members: members.length,
        reachable,
        zones: clusterZones.length,
        synced,
        healthy,
      };
    }),
  );

  let dnssecProblems = $derived(
    localZones.filter((zone) =>
      zone.dnssec_state === "ds_mismatch"
      || zone.dnssec_state === "broken"
      || zone.dnssec_state === "waiting_for_parent_ds").length,
  );

  let signedZones = $derived(localZones.filter((zone) => zone.dnssec_state !== "unsigned"));
  let remoteZones = $derived(zones.filter((zone) => zone.remote === true));
  let connectedRemoteCount = $derived(remoteConnections.filter((entry) => entry.status === "connected").length);
  let remoteConnectionProblem = $derived(remoteConnections.some((entry) => entry.status !== "connected"));
  let remoteConnectionStateUnknown = $derived(auth.isAdmin && remoteZones.length > 0 && remoteConnections.length === 0);
  let remoteZonesKnown = $derived(remoteZones.filter((zone) => zone.remote_available !== false && !zone.remote_stale));
  let remoteZonesUnknown = $derived(remoteZones.length - remoteZonesKnown.length);
  let remoteZonesInSync = $derived(remoteZonesKnown.filter((zone) => syncStatus(zone).tone === "ok").length);

  function remoteConnectionStatus(connection: FederationConnection): { label: string; tone: "ok" | "warn" | "critical" | "neutral" } {
    const status = connection.status;
    if (status === "connected" || status === "online") return { label: t("common.state.connected"), tone: "ok" };
    if (status === "offline") {
      const last = Date.parse(connection.last_success_at || "");
      const offlineFor = Number.isFinite(last) ? Date.now() - last : Number.POSITIVE_INFINITY;
      return offlineFor >= 15 * 60 * 1000
        ? { label: t("common.state.offline"), tone: "critical" }
        : { label: t("common.state.unreachable"), tone: "warn" };
    }
    if (status === "revoked") return { label: t("common.action.revoke"), tone: "critical" };
    if (status === "invalid") return { label: t("common.state.invalid"), tone: "critical" };
    if (status === "error") return { label: t("common.state.error"), tone: "critical" };
    return { label: status || t("common.state.unknown"), tone: "neutral" };
  }

  let remoteSummaries = $derived.by(() => remoteConnections.map((connection) => {
    const connectionNodes = remoteNodes.filter((node) => node.remote_instance_name === connection.display_name);
    const connectionClusters = remoteClusters.filter((cluster) => cluster.remote_instance_name === connection.display_name);
    const connectionZones = remoteZones.filter((zone) => zone.remote_instance_name === connection.display_name);
    const clusterRows = connectionClusters.map((cluster) => {
      const members = cluster.node_ids
        .map((id) => connectionNodes.find((node) => node.id === id))
        .filter((node): node is Node => Boolean(node));
      const clusterZones = connectionZones.filter((zone) => zone.cluster_id === cluster.id);
      const reachable = members.filter((node) => node.status === "healthy").length;
      const synced = clusterZones.filter((zone) => syncStatus(zone).tone === "ok").length;
      const available = connection.status === "connected" && cluster.remote_available !== false && !cluster.remote_stale && !remoteLoading;
      return {
        cluster,
        members: members.length,
        reachable,
        zones: clusterZones.length,
        synced,
        available,
        healthy: available && members.length > 0 && reachable === members.length && synced === clusterZones.length,
      };
    });
    return {
      connection,
      nodes: connectionNodes.length,
      healthyNodes: connectionNodes.filter((node) => node.status === "healthy").length,
      clusters: connectionClusters,
      clusterRows,
      zones: connectionZones.length,
      syncedZones: connectionZones.filter((zone) => syncStatus(zone).tone === "ok").length,
      stale: connectionZones.some((zone) => zone.remote_stale)
        || connectionNodes.some((node) => node.remote_stale)
        || connectionClusters.some((cluster) => cluster.remote_stale),
    };
  }));

  // For remote zones, synchronisation and infrastructure state are two
  // different statements. A zone can be in sync with the last known intended
  // state while a node of its remote cluster is down. The instance connection
  // itself then stays connected, but the affected zones are shown as
  // impaired on the dashboard.
  function remoteClusterStateForZone(zone: Zone): "healthy" | "impaired" | "unknown" {
    if (!auth.isAdmin) return "healthy";

    const summary = remoteSummaries.find((entry) =>
      entry.connection.display_name === zone.remote_instance_name);
    if (!summary) return "unknown";

    const clusterRow = summary.clusterRows.find((row) => row.cluster.id === zone.cluster_id);
    if (!clusterRow || !clusterRow.available) return "unknown";
    return clusterRow.healthy ? "healthy" : "impaired";
  }

  let remoteZonesClusterImpaired = $derived(
    remoteZonesKnown.filter((zone) => remoteClusterStateForZone(zone) === "impaired").length,
  );
  let remoteZonesClusterUnknown = $derived(
    remoteZonesKnown.filter((zone) => remoteClusterStateForZone(zone) === "unknown").length,
  );

  let problems = $derived.by<Problem[]>(() => {
    if (!dashboard) return [];
    const found: Problem[] = [];

    for (const node of dashboard.node_problems ?? []) {
      found.push({
        severity: "critical",
        title: t("dashboard.unreachable_subject", { subject: node.name }),
        detail: node.message || t("dashboard.node.api_not_answering"),
        href: `/infrastructure/nodes/${node.id}`,
      });
    }

    for (const zone of dashboard.zone_problems ?? []) {
      const missing = zones.find((item) => item.id === zone.id)?.missing_since;
      found.push({
        severity: missing ? "critical" : "warning",
        title: missing ? t("dashboard.attention.zone_missing", { name: zone.name }) : t("dashboard.attention.zone_out_of_sync", { name: zone.name }),
        detail: (zone.problems ?? []).join(" · "),
        href: `/zones/${zone.id}`,
      });
    }

    for (const zone of zones) {
      if (zone.dnssec_state === "ds_mismatch" || zone.dnssec_state === "broken") {
        found.push({
          severity: "critical",
          title: t("dashboard.incident.ds_mismatch", { zone: zone.name }),
          detail: t("dnssec.warning.resolvers_fail"),
          href: `/zones/${zone.id}`,
        });
      }
    }

    const today = new Date().toISOString().slice(0, 10);
    for (const notice of dashboard.secret_notices ?? []) {
      if (notice.source === "mail_account") {
        found.push({
          severity: "critical",
          title: t("dashboard.secret.mail_account"),
          detail: t("mail.account.expired"),
          href: "/settings/mail",
        });
        continue;
      }
      const expired = notice.expires_on < today;
      const date = formatDay(notice.expires_on);
      found.push({
        severity: expired ? "critical" : "warning",
        title: notice.source === "sso" ? t("dashboard.secret.sso") : t("dashboard.secret.mail"),
        detail: expired ? t("dashboard.secret.expired", { date }) : t("dashboard.secret.expires", { date }),
        href: notice.source === "sso" ? "/settings/sign-in" : "/settings/mail",
      });
    }

    // Critical first, otherwise in the order found.
    return found.sort((a, b) => (a.severity === b.severity ? 0 : a.severity === "critical" ? -1 : 1));
  });

  let counts = $derived(dashboard?.counts);
</script>

<PageHeader title={t("nav.overview")} />

<div class="page-body">
  {#if loading && !counts}
    <LoadingState what={t("nav.overview")} rows={4} />
  {:else if !counts}
    <div class="message critical dashboard-load-error">
      <strong>{t("dashboard.error.load_failed")}</strong>
      <span>{loadError || t("dashboard.empty")}</span>
      <button type="button" class="btn secondary small" onclick={() => restartLoad(true)}>{t("common.action.retry")}</button>
    </div>
  {:else}
    {#if loadError}
      <div class="message warning dashboard-refresh-error">
        <span>{t("dashboard.error.refresh_failed")}</span>
        <button type="button" class="btn secondary small" onclick={() => restartLoad(false)}>{t("common.action.retry")}</button>
      </div>
    {/if}
    <section class="metrics">
      <MetricCard
        value={`${zonesInSync} / ${localZones.length}`}
        label={t("dashboard.metric.local_zones_in_sync")}
        tone={localZones.length === 0 ? "neutral" : zonesInSync === localZones.length ? "ok" : "warn"}
        detail={zonesInSync < localZones.length
          ? t("dashboard.detail.with_deviations", { count: localZones.length - zonesInSync })
          : undefined}
        ratio={localZones.length ? zonesInSync / localZones.length : undefined}
        onclick={() => router.go("/zones")}
      />

      {#if signedZones.length > 0}
        <MetricCard
          value={`${signedZones.length - dnssecProblems} / ${signedZones.length}`}
          label={t("dashboard.metric.dnssec_ok")}
          tone={dnssecProblems === 0 ? "ok" : "critical"}
          detail={dnssecProblems > 0 ? t("dashboard.detail.with_findings", { count: dnssecProblems }) : undefined}
          ratio={signedZones.length ? (signedZones.length - dnssecProblems) / signedZones.length : undefined}
          onclick={() => router.go("/zones")}
        />
      {:else}
        <MetricCard value="0" label={t("dashboard.metric.zones_with_dnssec")} tone="neutral" />
      {/if}

      {#if auth.isAdmin}
        <MetricCard
          value={`${clusterHealth.filter((entry) => entry.healthy).length} / ${clusterHealth.length}`}
          label={t("dashboard.metric.clusters_healthy")}
          tone={clusterHealth.length === 0
            ? "neutral"
            : clusterHealth.every((entry) => entry.healthy) ? "ok" : "warn"}
          detail={clusterHealth.some((entry) => !entry.healthy)
            ? t("dashboard.metric.impaired_count", { count: clusterHealth.filter((entry) => !entry.healthy).length })
            : undefined}
          ratio={clusterHealth.length
            ? clusterHealth.filter((entry) => entry.healthy).length / clusterHealth.length
            : undefined}
          onclick={() => router.go("/infrastructure/clusters")}
        />
      {/if}

      <MetricCard
        value={`${counts.nodes_healthy} / ${counts.nodes}`}
        label={t("dashboard.metric.nodes_reachable")}
        tone={counts.nodes === 0 ? "neutral" : counts.nodes_healthy === counts.nodes ? "ok" : "critical"}
        detail={counts.nodes_healthy < counts.nodes
          ? t("dashboard.unreachable_subject", { subject: counts.nodes - counts.nodes_healthy })
          : undefined}
        ratio={counts.nodes ? counts.nodes_healthy / counts.nodes : undefined}
        onclick={auth.isAdmin ? () => router.go("/infrastructure/nodes") : undefined}
      />

      {#if remoteZones.length > 0}
        <MetricCard
          value={`${remoteZonesInSync} / ${remoteZones.length}`}
          label={t("dashboard.metric.remote_zones_in_sync")}
          loading={remoteLoading}
          tone={remoteLoading
            || remoteZonesUnknown > 0
            || remoteZonesClusterUnknown > 0
            || remoteZonesClusterImpaired > 0
            || (auth.isAdmin && (remoteConnectionProblem || remoteConnectionStateUnknown))
              ? "warn"
              : remoteZonesInSync === remoteZones.length ? "ok" : "warn"}
          detail={remoteLoading
            ? t("dashboard.metric.remote_checking")
            : remoteZonesUnknown > 0
              ? t("dashboard.detail.unknown_status", { count: remoteZonesUnknown })
              : auth.isAdmin && remoteConnectionProblem
                ? t("dashboard.metric.remote_unreachable")
                : auth.isAdmin && remoteConnectionStateUnknown
                  ? t("dashboard.metric.remote_status_unknown")
                  : remoteZonesClusterUnknown > 0
                    ? t("dashboard.detail.unknown_cluster_status", { count: remoteZonesClusterUnknown })
                    : remoteZonesClusterImpaired > 0
                      ? t("dashboard.metric.impaired_by_remote", { count: remoteZonesClusterImpaired })
                      : remoteZones.length > remoteZonesInSync ? t("dashboard.detail.with_deviations", { count: remoteZones.length - remoteZonesInSync }) : undefined}
          ratio={!remoteLoading
            && remoteZones.length
            && remoteZonesUnknown === 0
            && remoteZonesClusterUnknown === 0
            ? remoteZonesInSync / remoteZones.length
            : undefined}
          onclick={() => router.go("/zones")}
        />
      {/if}

      {#if auth.isAdmin && (remoteLoading || remoteConnections.length > 0)}
        <MetricCard
          value={`${connectedRemoteCount} / ${remoteConnections.length}`}
          label={t("dashboard.metric.remote_instances_connected")}
          loading={remoteLoading}
          tone={remoteLoading ? "warn" : remoteConnections.length === 0 ? "neutral" : connectedRemoteCount === remoteConnections.length ? "ok" : "warn"}
          detail={remoteLoading
            ? t("dashboard.metric.connections_checking")
            : connectedRemoteCount < remoteConnections.length
              ? t("dashboard.detail.connection_problem", { count: remoteConnections.length - connectedRemoteCount })
              : undefined}
          ratio={!remoteLoading && remoteConnections.length ? connectedRemoteCount / remoteConnections.length : undefined}
          onclick={() => router.go("/connections")}
        />
      {/if}
    </section>

    {#if clusterHealth.length > 0}
      <section class="section">
        <div class="section-head"><h2>{t("terms.cluster")}</h2></div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t("terms.cluster")}</th><th>{t("terms.nodes")}</th><th>{t("terms.zones")}</th><th>{t("common.state.in_sync")}</th><th>{t("common.field.status")}</th>
              </tr>
            </thead>
            <tbody>
              {#each clusterHealth as entry (entry.cluster.id)}
                <tr class="clickable" onclick={() => router.go(`/infrastructure/clusters/${entry.cluster.id}`)}>
                  <td class="cell-primary">{entry.cluster.name}</td>
                  <td>{entry.reachable} / {entry.members}</td>
                  <td>{entry.zones}</td>
                  <td>{entry.synced} / {entry.zones}</td>
                  <td>
                    <StatusBadge
                      label={entry.healthy ? t("common.state.healthy") : t("common.state.impaired")}
                      tone={entry.healthy ? "ok" : "warn"}
                    />
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </section>
    {/if}

    {#if dashboardNodes.length > 0}
      <section class="section">
        <div class="section-head"><h2>{t("terms.nodes")}</h2></div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t("terms.node")}</th><th>{t("common.field.status")}</th><th>{t("common.field.incident_since")}</th><th>{t("dashboard.availability.title")}</th>
                <th class="secondary">{t("common.field.history")}</th><th>{t("common.field.response_time")}</th><th>{t("common.field.last_check")}</th>
              </tr>
            </thead>
            <tbody>
              {#each dashboardNodes as node (node.id)}
                {@const status = nodeState(node)}
                {@const measured = metrics?.nodes.find((entry) => entry.subject_id === node.id)}
                <tr class:clickable={auth.isAdmin} onclick={() => { if (auth.isAdmin) router.go(`/infrastructure/nodes/${node.id}`); }}>
                  <td class="cell-primary">{node.name}</td>
                  <td><StatusBadge label={status.label} tone={status.tone} /></td>
                  <td>
                    {#if node.status !== "healthy" && measured?.current_downtime_started_at}
                      <span title={measured.current_downtime_approximate ? t("dashboard.availability.before_history") : undefined}>
                        {measured.current_downtime_approximate ? "mind. " : ""}{exactTime(measured.current_downtime_started_at)}
                      </span>
                      <span class="cell-sub">{longDuration(measured.current_downtime_seconds)}</span>
                    {:else}
                      —
                    {/if}
                  </td>
                  <td>
                    {measured ? `${(measured.availability * 100).toFixed(1)} %` : "—"}
                  </td>
                  <td class="secondary">
                    <HealthSparkline samples={measured?.strip ?? []} label={t("dashboard.availability.history")} />
                  </td>
                  <td class="mono" title={measured?.latency_available && measured.latency_at
                    ? t("dashboard.availability.measured", { time: measured.latency_at }) : undefined}>
                    {measured?.latency_available ? `${measured.latency_ms} ms` : "—"}
                  </td>
                  <td><TimeAgo value={node.last_checked_at} /></td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </section>
    {/if}
    {#if remoteConnections.length > 0}
      <section class="section">
        <div class="section-head">
          <div>
            <h2>{t("federation.connected_instances")}</h2>
            <p class="section-description">{t("dashboard.remote.subtitle")}</p>
          </div>
          <button type="button" class="btn secondary small" onclick={() => router.go("/connections")}>{t("common.action.manage")}</button>
        </div>

        <div class="remote-instance-list">
          {#each remoteSummaries as entry (entry.connection.id)}
            {@const connectionStatus = remoteConnectionStatus(entry.connection)}
            <div class="remote-instance-block">
              <div class="remote-instance-head">
                <div>
                  <h3>{entry.connection.display_name}</h3>
                  <div class="cell-sub">
                    {t("dashboard.remote.version_last_contact", { version: entry.connection.remote_version || "—" })} <TimeAgo value={entry.connection.last_success_at} />
                  </div>
                </div>
                <div class="remote-status-inline">
                  {#if remoteLoading}<span class="inline-spinner" aria-label={t("dashboard.remote.checking")}></span>{/if}
                  <StatusBadge
                    label={remoteLoading ? t("common.state.checking") : connectionStatus.label}
                    tone={remoteLoading ? "warn" : entry.stale && connectionStatus.tone === "ok" ? "warn" : connectionStatus.tone}
                    title={entry.connection.last_error || (entry.stale ? t("dashboard.remote.partly_stale") : undefined)}
                  />
                </div>
              </div>

              {#if entry.clusterRows.length === 0}
                <div class="message neutral small">{t("dashboard.remote.no_cluster_shared")}</div>
              {:else}
                <div class="table-wrap">
                  <table>
                    <thead>
                      <tr><th>{t("terms.cluster")}</th><th>{t("terms.nodes")}</th><th>{t("terms.zones")}</th><th>{t("common.state.in_sync")}</th><th>{t("common.field.status")}</th></tr>
                    </thead>
                    <tbody>
                      {#each entry.clusterRows as row (row.cluster.id)}
                        <tr>
                          <td class="cell-primary">{row.cluster.name}</td>
                          <td>{row.reachable} / {row.members}</td>
                          <td>{row.zones}</td>
                          <td>{row.synced} / {row.zones}</td>
                          <td>
                            <StatusBadge
                              label={!row.available ? t("common.state.unknown_status") : row.healthy ? t("common.state.healthy") : t("common.state.impaired")}
                              tone={row.healthy ? "ok" : "warn"}
                              title={!row.available ? t("federation.remote.unreliable") : undefined}
                            />
                          </td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                </div>
              {/if}
            </div>
          {/each}
        </div>
      </section>
    {/if}

    <section class="section">
      <div class="section-head">
        <div>
          <h2>{t("dashboard.stats.title")}</h2>
            <p class="section-description">{t("dashboard.stats.explanation")}</p>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>{t("terms.node")}</th><th>{t("dashboard.traffic.udp")}</th><th>{t("dashboard.traffic.tcp")}</th><th>{t("dashboard.stats.servfail")}</th><th>{t("dashboard.stats.timeouts")}</th><th>{t("dashboard.stats.latency")}</th><th>{t("dashboard.stats.packet_cache")}</th><th>{t("dashboard.stats.query_cache")}</th></tr>
            </thead>
            <tbody>
              {#each metrics?.powerdns_stats ?? [] as stat (stat.subject_id)}
                <tr>
                  <td class="cell-primary">{stat.subject_name}</td>
                  {#if stat.available}
                    <td class="mono">{number(stat.udp_queries)}</td>
                    <td class="mono">{number(stat.tcp_queries)}</td>
                    <td class="mono">{number(stat.servfail_packets)}</td>
                    <td class="mono">{number(stat.timedout_packets)}</td>
                    <td class="mono">{stat.latency_us > 0 ? `${number(stat.latency_us)} µs` : "—"}</td>
                    <td class="mono">{hitRate(stat.packetcache_hit, stat.packetcache_miss)}</td>
                    <td class="mono">{hitRate(stat.query_cache_hit, stat.query_cache_miss)}</td>
                  {:else}
                    <td colspan="7" class="muted">
                      {#if metricsLoading}
                        {t("dashboard.stats.loading")}
                      {:else if stat.error}
                        {t("dashboard.stats.failed", { error: stat.error })}
                      {:else}
                        {t("dashboard.stats.node_unavailable")}
                      {/if}
                    </td>
                  {/if}
                </tr>
              {/each}
              {#if (metrics?.powerdns_stats ?? []).length === 0}
                <tr><td colspan="8" class="muted">{t("dashboard.stats.none")}</td></tr>
              {/if}
            </tbody>
          </table>
        </div>
    </section>

    <section class="section">
      <div class="section-head">
        <h2>{t("common.field.history")}</h2>
          <select class="inline-select" bind:value={hours} onchange={() => void loadMetrics()}>
            <option value={6}>{t("common.period.hours_6")}</option>
            <option value={24}>{t("common.period.hours_24")}</option>
            <option value={72}>{t("common.period.days_3")}</option>
            <option value={168}>{t("common.period.days_7")}</option>
            <option value={336}>{t("common.period.days_14")}</option>
            <option value={720}>{t("common.period.days_30")}</option>
          </select>
        </div>
  
        <div class="chart-grid">
          <div class="card chart-card">
            <div class="chart-title">{t("dashboard.reachability.title")}</div>
            <RatioChart buckets={metrics?.node_series ?? []} />
          </div>
          <div class="card chart-card">
            <div class="chart-title">{t("dashboard.traffic.title")}</div>
            <QueryTrafficChart buckets={metrics?.traffic_series ?? []} />
          </div>
        </div>
    </section>

    {#if problems.length > 0}
      <section class="section">
        <div class="section-head"><h2>{t("dashboard.incidents.title")}</h2></div>
        <div class="problem-list">
          {#each problems as problem, index (index)}
            <div class="problem" class:critical={problem.severity === "critical"}>
              <StatusBadge
                label={problem.severity === "critical" ? t("common.severity.critical") : t("common.severity.warning")}
                tone={problem.severity === "critical" ? "critical" : "warn"}
              />
              <div class="problem-text">
                <div class="problem-title">{problem.title}</div>
                {#if problem.detail}
                  <div class="problem-detail">{problem.detail}</div>
                {/if}
              </div>
              <button type="button" class="btn secondary small" onclick={() => router.go(problem.href)}>
                {t("common.action.open")}
              </button>
            </div>
          {/each}
        </div>
      </section>
    {/if}

  {/if}
</div>

<style>
  .dashboard-load-error, .dashboard-refresh-error { display: flex; align-items: center; gap: .75rem; flex-wrap: wrap; }
  .dashboard-load-error span, .dashboard-refresh-error span { flex: 1 1 24rem; }
  .remote-status-inline { display: inline-flex; align-items: center; gap: .45rem; }
  .inline-spinner { width: .75rem; height: .75rem; border: 2px solid var(--border); border-top-color: var(--accent); border-radius: 999px; animation: dashboard-spin .8s linear infinite; flex: 0 0 auto; }
  @keyframes dashboard-spin { to { transform: rotate(360deg); } }
</style>
