<script lang="ts">
  import { t } from "$lib/i18n";
  import type { Cluster, Node } from "$lib/api/types";
  import Modal from "$lib/components/Modal.svelte";
  import Field from "$lib/components/Field.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import {
    addClusterNode, createCluster, removeClusterNode, updateCluster,
  } from "./infrastructure.api";

  interface Props {
    open: boolean;
    cluster: Cluster | null;
    nodes: Node[];
    onsaved: () => void;
  }

  let { open = $bindable(), cluster, nodes, onsaved }: Props = $props();

  let name = $state("");
  let description = $state("");
  let primaryNodeId = $state("");
  let nameservers = $state("");
  let selectedNodeIds = $state<string[]>([]);
  let error = $state("");
  let busy = $state(false);

  $effect(() => {
    if (!open) return;

    name = cluster?.name ?? "";
    description = cluster?.description ?? "";
    primaryNodeId = cluster?.primary_node_id ?? "";
    nameservers = cluster?.default_nameservers ?? "";
    selectedNodeIds = [...(cluster?.node_ids ?? [])];
    error = "";
  });

  let selectedNodes = $derived(
    selectedNodeIds
      .map((id) => nodes.find((node) => node.id === id))
      .filter((node): node is Node => Boolean(node)),
  );

  $effect(() => {
    if (!open || !cluster) return;
    if (primaryNodeId && !selectedNodeIds.includes(primaryNodeId)) {
      primaryNodeId = selectedNodeIds[0] ?? "";
    }
    if (!primaryNodeId && selectedNodeIds.length > 0) {
      primaryNodeId = selectedNodeIds[0];
    }
  });

  function belongsToOtherCluster(node: Node): boolean {
    return Boolean(cluster && node.cluster_id && node.cluster_id !== cluster.id);
  }

  async function submit() {
    error = "";
    busy = true;

    try {
      if (cluster) {
        const original = new Set(cluster.node_ids);
        const selected = new Set(selectedNodeIds);
        const additions = selectedNodeIds.filter((id) => !original.has(id));
        const removals = cluster.node_ids.filter((id) => !selected.has(id));

        // New members must exist before they can be selected as primary.
        for (const nodeId of additions) {
          await addClusterNode(cluster.id, nodeId);
        }

        await updateCluster(cluster.id, {
          name: name.trim(),
          description: description.trim(),
          primary_node_id: primaryNodeId,
          default_nameservers: nameservers,
        });

        // The primary is changed first so the previous primary can be removed safely.
        for (const nodeId of removals) {
          await removeClusterNode(cluster.id, nodeId);
        }
      } else {
        await createCluster(name.trim(), description.trim());
      }

      toasts.ok(cluster ? t("clusters.message.saved") : t("clusters.message.created"));
      open = false;
      onsaved();
    } catch (caught) {
      error = caught instanceof Error ? caught.message : t("clusters.error.save_failed");
    } finally {
      busy = false;
    }
  }
</script>

<Modal
  bind:open
  title={cluster ? t("clusters.edit.title", { name: cluster.name }) : t("clusters.action.create")}
  wide
  confirmLabel={t("common.action.save")}
  {busy}
  onconfirm={submit}
  oncancel={() => (open = false)}
>
  <Field label={t("common.field.name")}>
    <input type="text" bind:value={name} maxlength="64" />
  </Field>

  <Field label={t("common.field.description")} optional>
    <input type="text" bind:value={description} maxlength="200" />
  </Field>

  {#if cluster}
    <Field
      label={t("clusters.field.nodes")}
      hint={t("clusters.field.nodes_hint")}
    >
      <div class="cluster-node-picker">
        {#each nodes as node (node.id)}
          <label class:disabled={belongsToOtherCluster(node) || (!node.active && !selectedNodeIds.includes(node.id))}>
            <input
              type="checkbox"
              value={node.id}
              bind:group={selectedNodeIds}
              disabled={belongsToOtherCluster(node) || (!node.active && !selectedNodeIds.includes(node.id))}
            />
            <span>
              <strong>{node.name}</strong>
              <small>
                {belongsToOtherCluster(node)
                  ? t("clusters.member.in_other", { cluster: node.cluster_name || t("clusters.member.other_cluster") })
                  : !node.active ? t("connection.status.saved_inactive") : node.api_url}
              </small>
            </span>
          </label>
        {/each}
      </div>
    </Field>

    <Field
      label={t("clusters.field.primary")}
      hint={t("clusters.field.primary_hint")}
    >
      <select bind:value={primaryNodeId} disabled={selectedNodes.length === 0}>
        {#if selectedNodes.length === 0}
          <option value="">{t("clusters.field.no_node_selected")}</option>
        {/if}
        {#each selectedNodes as node (node.id)}
          <option value={node.id}>{node.name}</option>
        {/each}
      </select>
    </Field>

    <Field
      label={t("clusters.field.nameservers")}
      hint={t("clusters.field.nameservers_hint")}
    >
      <textarea rows="3" bind:value={nameservers} placeholder={t("example.nameservers")}></textarea>
    </Field>
  {:else}
    <p class="hint">
      {t("clusters.create.hint")}
    </p>
  {/if}

  {#if error}
    <p class="message error">{error}</p>
  {/if}
</Modal>
