<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import SearchField from "$lib/components/SearchField.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { t } from "$lib/i18n";
  import type { Node } from "$lib/api/types";
  import { api } from "$lib/api/client";
  import { auth } from "$lib/auth/auth.store.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";

  import EmptyState from "$lib/components/EmptyState.svelte";
  import Modal from "$lib/components/Modal.svelte";
  import Field from "$lib/components/Field.svelte";
  import ConfirmDialog from "$lib/components/ConfirmDialog.svelte";

  interface Props { nodes: Node[]; }
  let { nodes }: Props = $props();

  interface Key {
    id: string; name: string; algorithm: string; node_ids: string[];
  }

  let keys = $state<Key[]>([]);
  let filter = $state("");

  function installedOn(key: Key): string {
    return key.node_ids.map((id) => nodes.find((node) => node.id === id)?.name).filter(Boolean).join(", ");
  }

  const keySort = new TableSort<Key>({
    name: (key) => key.name,
    algorithm: (key) => key.algorithm,
    nodes: (key) => installedOn(key),
  }, "name");
  let visibleKeys = $derived.by(() => {
    const needle = filter.trim().toLowerCase();
    return keySort.apply(keys.filter((key) => !needle
      || [key.name, key.algorithm, installedOn(key)].some((value) => value.toLowerCase().includes(needle))));
  });
  let createOpen = $state(false);
  let deleting = $state<Key | null>(null);
  let name = $state("");
  let originNode = $state("");
  let busy = $state(false);

  async function load() {
    try {
      const result = await api.get<{ keys: Key[] }>("/api/v1/tsig-keys");
      keys = result.keys ?? [];
    } catch {
      keys = [];
    }
  }

  $effect(() => { void load(); });

  $effect(() => {
    if (createOpen && nodes.length > 0 && !originNode) originNode = nodes[0].id;
  });

  async function create() {
    busy = true;
    try {
      await api.post("/api/v1/tsig-keys", { name: name.trim(), node_id: originNode });
      toasts.ok(t("tsig.message.created"));
      createOpen = false;
      name = "";
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("tsig.error.create_failed"));
    } finally {
      busy = false;
    }
  }

  async function install(key: Key, nodeId: string) {
    try {
      await api.post(`/api/v1/tsig-keys/${key.id}/install`, { node_id: nodeId });
      toasts.ok(t("tsig.message.installed"));
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("tsig.error.install_failed"));
    }
  }

  async function remove() {
    if (!deleting) return;
    busy = true;
    try {
      await api.delete(`/api/v1/tsig-keys/${deleting.id}`);
      toasts.ok(t("tsig.message.removed"));
      deleting = null;
      await load();
    } finally {
      busy = false;
    }
  }

  function missingOn(key: Key): Node[] {
    return nodes.filter((node) => !key.node_ids.includes(node.id));
  }
</script>

<section class="section">
  <div class="section-head">
    <h2>{t("tsig.title")}</h2>
    {#if auth.isAdmin && nodes.length > 0}
      <button type="button" class="btn secondary small push-right"
              onclick={() => (createOpen = true)}>
        {t("tsig.action.create")}
      </button>
    {/if}
  </div>

  <p class="section-hint">
    {t("tsig.explanation")}
  </p>

  {#if keys.length === 0}
    <EmptyState title={t("tsig.empty")}
                description={t("tsig.empty_hint")} />
  {:else}
    <SearchField bind:value={filter} placeholder={t("common.search.placeholder")}
                 count={t("common.count_of", { shown: visibleKeys.length, total: keys.length })} />
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <SortHeader sort={keySort} key="name" label={t("terms.key")} />
            <SortHeader sort={keySort} key="algorithm" label={t("tsig.field.algorithm")} />
            <SortHeader sort={keySort} key="nodes" label={t("tsig.field.installed_on")} />
            <th class="right"></th>
          </tr>
        </thead>
        <tbody>
          {#each visibleKeys as key (key.id)}
            {@const missing = missingOn(key)}
            <tr>
              <td class="cell-primary">{key.name}</td>
              <td class="mono">{key.algorithm}</td>
              <td>
                {installedOn(key) || t("tsig.installed_nowhere")}
                {#if missing.length > 0}
                  <div class="cell-sub">
                    {t("tsig.field.missing_on", { nodes: missing.map((node) => node.name).join(", ") })}
                  </div>
                {/if}
              </td>
              <td class="right">
                {#if auth.isAdmin}
                  {#if missing.length > 0}
                    <select onchange={(event) => {
                      const value = event.currentTarget.value;
                      if (value) void install(key, value);
                      event.currentTarget.value = "";
                    }}>
                      <option value="">{t("tsig.action.install_on")}</option>
                      {#each missing as node (node.id)}
                        <option value={node.id}>{node.name}</option>
                      {/each}
                    </select>
                  {/if}
                  <button type="button" class="btn danger small" onclick={() => (deleting = key)}>
                    {t("common.action.remove")}
                  </button>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</section>

<Modal bind:open={createOpen} title={t("tsig.create.title")} confirmLabel={t("common.action.generate")} {busy}
       onconfirm={create} oncancel={() => (createOpen = false)}>
  <Field label={t("common.field.name")} hint={t("tsig.create.name_hint")}>
    <input type="text" bind:value={name} placeholder={t("example.tsig_name")} maxlength="64" />
  </Field>
  <Field
    label={t("tsig.create.on_node")}
    hint={t("tsig.create.on_node_hint")}
  >
    <select bind:value={originNode}>
      {#each nodes as node (node.id)}
        <option value={node.id}>{node.name}</option>
      {/each}
    </select>
  </Field>
</Modal>

<ConfirmDialog
  open={deleting !== null}
  title={deleting ? t("tsig.delete.title", { name: deleting.name }) : ""}
  danger
  {busy}
  confirmLabel={t("tsig.delete.everywhere")}
  facts={[
    [t("common.state.will_be_removed"), t("tsig.delete.removes_key")],
    [t("common.field.consequence"), t("tsig.delete.breaks_transfers")],
  ]}
  onconfirm={remove}
  oncancel={() => (deleting = null)}
/>
