<script lang="ts">
  import { t } from "$lib/i18n";
  import type { Cluster, Node, Zone } from "$lib/api/types";
  import Modal from "$lib/components/Modal.svelte";
  import Field from "$lib/components/Field.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import { addSecondary } from "./zones.api";

  interface Props {
    open: boolean;
    zone: Zone;
    nodes: Node[];
    clusters: Cluster[];
    onadded: () => void;
  }

  let { open = $bindable(), zone, nodes, clusters, onadded }: Props = $props();

  let selected = $state("");
  let error = $state("");
  let busy = $state(false);

  let cluster = $derived(clusters.find((entry) => entry.id === zone.cluster_id));

  // Candidates are the cluster members that do not carry the zone yet.
  // Without a cluster all nodes are offered.
  let candidates = $derived.by(() => {
    const used = new Set(zone.placements.map((placement) => placement.node_id));
    const pool = cluster
      ? nodes.filter((node) => cluster.node_ids.includes(node.id))
      : nodes;
    return pool.filter((node) => !used.has(node.id));
  });

  $effect(() => {
    if (open && candidates.length > 0 && !selected) selected = candidates[0].id;
  });

  async function submit() {
    if (!selected) return;

    busy = true;
    error = "";
    try {
      const result = await addSecondary(zone.id, selected);
      toasts.ok(result.operation?.message ?? t("secondaries.message.created"));
      open = false;
      selected = "";
      onadded();
    } catch (caught) {
      error = caught instanceof Error ? caught.message : t("secondaries.error.create_failed");
    } finally {
      busy = false;
    }
  }
</script>

<Modal
  bind:open
  title={t("secondaries.create.title", { zone: zone.name })}
  confirmLabel={candidates.length > 0 ? t("common.action.set_up") : undefined}
  busy={busy}
  onconfirm={submit}
  oncancel={() => (open = false)}
>
  {#if candidates.length === 0}
    <p class="message warn">
      {cluster && cluster.node_ids.length === 0
        ? t("secondaries.create.cluster_no_nodes", { cluster: cluster.name })
        : t("secondaries.create.all_have_zone")}
    </p>
  {:else}
    <Field
      label={t("terms.node")}
      hint={t("secondaries.create.hint")}
    >
      <select bind:value={selected}>
        {#each candidates as node (node.id)}
          <option value={node.id}>{node.name} — {node.api_url}</option>
        {/each}
      </select>
    </Field>
  {/if}

  {#if error}
    <p class="message error">{error}</p>
  {/if}
</Modal>
