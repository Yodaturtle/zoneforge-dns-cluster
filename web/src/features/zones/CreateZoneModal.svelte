<script lang="ts">
  import { t } from "$lib/i18n";
  import type { Cluster, Node, Zone } from "$lib/api/types";
  import Modal from "$lib/components/Modal.svelte";
  import Field from "$lib/components/Field.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import { createZone, validateNameserver } from "./zones.api";

  interface Props {
    open: boolean;
    clusters: Cluster[];
    nodes: Node[];
    oncreated: (zone: Zone) => void;
  }

  let { open = $bindable(), clusters, nodes, oncreated }: Props = $props();

  let name = $state("");
  let clusterId = $state("");
  let nameserverOverride = $state("");
  let error = $state("");
  let busy = $state(false);

  let localClusters = $derived(clusters.filter((entry) => !entry.remote));
  let remoteClusters = $derived(clusters.filter((entry) => entry.remote));

  $effect(() => {
    if (!open) return;
    if (!clusters.some((entry) => entry.id === clusterId)) {
      clusterId = clusters[0]?.id ?? "";
    }
  });

  let cluster = $derived(clusters.find((entry) => entry.id === clusterId));
  let primaryNode = $derived(
    cluster ? nodes.find((node) => node.id === cluster.primary_node_id) : undefined,
  );
  let secondaryNodes = $derived(
    cluster
      ? cluster.node_ids
          .filter((id) => id !== cluster.primary_node_id)
          .map((id) => nodes.find((node) => node.id === id))
          .filter((node): node is Node => Boolean(node))
      : [],
  );
  let clusterNameservers = $derived(
    (cluster?.default_nameservers ?? "").split("\n").map((line) => line.trim()).filter(Boolean),
  );

  let blocker = $derived.by(() => {
    if (clusters.length === 0) {
      return t("zones.create.no_cluster");
    }
    if (!cluster) return t("zones.create.cluster_required");
    if (cluster.remote && cluster.remote_stale) {
      return t("zones.create.remote_unreachable", { instance: cluster.remote_instance_name ?? t("zones.create.the_remote_connection") });
    }
    if (!cluster.primary_node_id) {
      return t("zones.create.no_primary", { cluster: cluster.name });
    }
    if (clusterNameservers.length === 0 && !nameserverOverride.trim()) {
      return t("zones.create.no_nameservers", { cluster: cluster.name });
    }
    return "";
  });

  async function submit() {
    error = "";

    if (!name) {
      error = t("zones.create.name_required");
      return;
    }
    if (name !== name.trim()) {
      error = t("zones.create.name_invalid");
      return;
    }
    if (!clusterId) {
      error = t("zones.create.cluster_required");
      return;
    }

    const nameservers = nameserverOverride.split("\n").map((line) => line.trim()).filter(Boolean);
    for (const nameserver of nameservers) {
      const problem = validateNameserver(nameserver);
      if (problem) {
        error = problem;
        return;
      }
    }

    busy = true;
    try {
      const result = await createZone({
        name,
        cluster_id: clusterId,
        nameservers: nameservers.length > 0 ? nameservers : undefined,
      });

      toasts.ok(result.operation?.message ?? t("zones.message.created"));
      reset();
      open = false;
      oncreated(result.zone);
    } catch (caught) {
      error = caught instanceof Error ? caught.message : t("zones.error.create_failed");
    } finally {
      busy = false;
    }
  }

  function reset() {
    name = "";
    nameserverOverride = "";
    error = "";
  }

  function cancel() {
    reset();
    open = false;
  }
</script>

<Modal
  bind:open
  title={t("zones.action.create")}
  confirmLabel={t("zones.action.create")}
  busy={busy || Boolean(blocker)}
  onconfirm={submit}
  oncancel={cancel}
>
  <Field label={t("zones.field.name")} hint={t("zones.create.idn_hint")}>
    <!-- svelte-ignore a11y_autofocus -->
    <input type="text" bind:value={name} placeholder={t("example.zone")} autofocus />
  </Field>

  <Field label={t("terms.cluster")} hint={t("zones.create.cluster_hint")}>
    <select bind:value={clusterId}>
      {#if localClusters.length > 0}
        <optgroup label={t("federation.this_instance")}>
          {#each localClusters as entry (entry.id)}
            <option value={entry.id}>{entry.name}</option>
          {/each}
        </optgroup>
      {/if}
      {#if remoteClusters.length > 0}
        <optgroup label={t("federation.connected_instances")}>
          {#each remoteClusters as entry (entry.id)}
            <option value={entry.id}>{entry.name} — {entry.remote_instance_name ?? t("federation.remote_short")}</option>
          {/each}
        </optgroup>
      {/if}
    </select>
  </Field>

  {#if cluster}
    <ul class="fact-list cluster-facts">
      <li>
        <span class="cluster-fact-label">{t("terms.primary")}</span>
        <span>{primaryNode?.name ?? cluster.primary_node_id ?? t("common.state.not_set")}</span>
      </li>
      <li>
        <span class="cluster-fact-label">{t("terms.secondaries")}</span>
        <span>{secondaryNodes.map((node) => node.name).join(", ") || t("common.state.none_lower")}</span>
      </li>
      <li>
        <span class="cluster-fact-label">{t("terms.nameserver")}</span>
        <span>{clusterNameservers.join(", ") || t("common.state.not_stored")}</span>
      </li>
    </ul>
  {/if}

  <Field
    label={t("zones.create.custom_nameservers")}
    hint={t("zones.create.custom_nameservers_hint")}
  >
    <textarea bind:value={nameserverOverride} rows="3" placeholder={t("example.nameservers")}></textarea>
  </Field>

  {#if blocker}
    <p class="message warn">{blocker}</p>
  {/if}
  {#if error}
    <p class="message error">{error}</p>
  {/if}
</Modal>


<style>
  .cluster-facts li {
    display: grid;
    grid-template-columns: 6.75rem minmax(0, 1fr);
    align-items: baseline;
  }

  .cluster-fact-label {
    color: var(--text);
  }

  @media (max-width: 520px) {
    .cluster-facts li {
      grid-template-columns: 5.75rem minmax(0, 1fr);
    }
  }
</style>
