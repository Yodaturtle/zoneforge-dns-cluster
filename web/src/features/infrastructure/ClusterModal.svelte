<script lang="ts">
  import { t } from "$lib/i18n";
  import type { Cluster, Node, Zone } from "$lib/api/types";
  import { api } from "$lib/api/client";
  import Modal from "$lib/components/Modal.svelte";
  import Field from "$lib/components/Field.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import {
    addClusterNode, createCluster, joinCluster, previewJoin, removeClusterNode, updateCluster,
  } from "./infrastructure.api";
  import type { JoinPreview } from "./infrastructure.api";

  interface Props {
    open: boolean;
    cluster: Cluster | null;
    nodes: Node[];
    onsaved: () => void;
  }

  let { open = $bindable(), cluster, nodes, onsaved }: Props = $props();
  let zoneCount = $state(0);

  let name = $state("");
  let description = $state("");
  let primaryNodeId = $state("");
  let nameservers = $state("");
  let selectedNodeIds = $state<string[]>([]);
  let error = $state("");
  let busy = $state(false);
  let previews = $state<JoinPreview[]>([]);
  let adoptConfirmed = $state(false);
  // Primary saved during this dialog for a cluster that had none yet.
  let savedPrimary = $state("");

  // Moving the primary of a cluster that carries zones needs a role change on
  // every zone; saving another primary here would only change the setting.
  let primaryLocked = $derived(Boolean(cluster?.primary_node_id) && zoneCount > 0);

  $effect(() => {
    if (!open) return;

    name = cluster?.name ?? "";
    description = cluster?.description ?? "";
    primaryNodeId = cluster?.primary_node_id ?? "";
    nameservers = cluster?.default_nameservers ?? "";
    selectedNodeIds = [...(cluster?.node_ids ?? [])];
    error = "";
    previews = [];
    adoptConfirmed = false;
    savedPrimary = "";
    // Locked until the zone count is known.
    zoneCount = cluster ? 1 : 0;
    if (cluster) {
      const id = cluster.id;
      void api.get<{ zones: Zone[] }>("/api/v1/zones").then((result) => {
        zoneCount = (result.zones ?? []).filter((zone) => zone.cluster_id === id && !zone.remote).length;
      }).catch(() => {
        // Unknown count: keep the primary locked rather than risk a silent move.
        zoneCount = 1;
      });
    }
  });

  // A changed selection invalidates the review of new members.
  $effect(() => {
    void selectedNodeIds.length;
    previews = [];
    adoptConfirmed = false;
  });

  let ownZones = $derived(previews.flatMap((entry) =>
    (entry.own_zones ?? []).map((zone) => ({ node: entry.node_name, zone: zone.name }))));
  let blocking = $derived(previews.flatMap((entry) => [
    ...(entry.blockers ?? []).map((reason) => `${entry.node_name}: ${reason}`),
    ...(entry.conflicts?.length
      ? [`${entry.node_name}: ${t("clusters.join.same_zones", { names: entry.conflicts.map((zone) => zone.name).join(", ") })}`]
      : []),
  ]));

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
        const removals = cluster.node_ids.filter((id) => !selected.has(id));

        // A cluster without a primary gets it first. The primary keeps its
        // zones; they can be adopted under Zones afterwards.
        if (!cluster.primary_node_id && !savedPrimary && primaryNodeId) {
          if (!original.has(primaryNodeId)) {
            await addClusterNode(cluster.id, primaryNodeId);
          }
          await updateCluster(cluster.id, { primary_node_id: primaryNodeId });
          savedPrimary = primaryNodeId;
        }
        const additions = selectedNodeIds.filter((id) => !original.has(id) && id !== savedPrimary);

        // New members are checked first: a node with zones of its own must
        // not lose them unseen, and same-named zones need a decision.
        if (additions.length > 0 && previews.length === 0) {
          previews = await Promise.all(additions.map((nodeId) => previewJoin(cluster.id, nodeId)));
          if (blocking.length > 0 || ownZones.length > 0) {
            return;
          }
        }
        if (blocking.length > 0) {
          return;
        }
        if (ownZones.length > 0 && !adoptConfirmed) {
          error = t("clusters.join.confirm_required");
          return;
        }

        // New members must exist before they can be selected as primary.
        for (const nodeId of additions) {
          const result = await joinCluster(cluster.id, nodeId, ownZones.length > 0);
          if (result.operation && result.operation.status !== "succeeded") {
            throw new Error(result.operation.message);
          }
        }

        await updateCluster(cluster.id, {
          name: name.trim(),
          description: description.trim(),
          ...(primaryLocked ? {} : { primary_node_id: primaryNodeId }),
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
              disabled={belongsToOtherCluster(node) || (!node.active && !selectedNodeIds.includes(node.id))
                || (primaryLocked && node.id === cluster.primary_node_id)}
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
      hint={primaryLocked ? t("clusters.field.primary_locked") : t("clusters.field.primary_hint")}
    >
      <select bind:value={primaryNodeId} disabled={selectedNodes.length === 0 || primaryLocked}>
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

  {#if blocking.length > 0}
    <div class="message error">
      <strong>{t("clusters.join.review_blocked")}</strong>
      {#each blocking as reason (reason)}<div class="small">{reason}</div>{/each}
    </div>
  {:else if ownZones.length > 0}
    <div class="message warn">
      <strong>{t("clusters.join.review_title", { count: ownZones.length })}</strong>
      <div class="small">{ownZones.map((entry) => `${entry.zone} (${entry.node})`).join(", ")}</div>
      <label class="checkbox">
        <input type="checkbox" bind:checked={adoptConfirmed} />
        <span>{t("clusters.join.adopt_confirm")}</span>
      </label>
    </div>
  {/if}

  {#if error}
    <p class="message error">{error}</p>
  {/if}
</Modal>
