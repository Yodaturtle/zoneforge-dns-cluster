<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { t } from "$lib/i18n";
  import { api, withStepUp } from "$lib/api/client";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import Modal from "$lib/components/Modal.svelte";
  import ConfirmDialog from "$lib/components/ConfirmDialog.svelte";
  import SearchField from "$lib/components/SearchField.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import TimeAgo from "$lib/components/TimeAgo.svelte";
  import { orphanReason, type OrphanAccount } from "./sso-admin";

  interface Props {
    open: boolean;
    /** The directory is read: a fresh comparison runs before showing. */
    directory: boolean;
  }

  let { open = $bindable(), directory }: Props = $props();

  type SortKey = "username" | "email" | "access_lost_reason" | "access_lost_at" | "last_login_at";

  let accounts = $state<OrphanAccount[]>([]);
  let loading = $state(false);
  let filter = $state("");
  let selected = $state<Set<string>>(new Set());
  let confirmOpen = $state(false);
  let deleting = $state(false);

  async function load() {
    loading = true;
    selected = new Set();
    try {
      const result = await api.get<{ accounts: OrphanAccount[] }>(`/api/v1/sso/orphans${directory ? "?refresh=1" : ""}`);
      accounts = result.accounts ?? [];
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("sso.orphans.load_failed"));
      accounts = [];
    } finally {
      loading = false;
    }
  }

  $effect(() => { if (open) void load(); });

  const rowSort = new TableSort<OrphanAccount>({
    username: (row) => row.username,
    email: (row) => row.email,
    access_lost_reason: (row) => row.access_lost_reason,
    access_lost_at: (row) => row.access_lost_at,
    last_login_at: (row) => row.last_login_at,
  }, "username", ["access_lost_at", "last_login_at"]);

  let visible = $derived.by(() => {
    const needle = filter.trim().toLowerCase();
    const rows = accounts.filter((account) => needle === "" ||
      [account.username, account.display_name, account.email].some((value) => value.toLowerCase().includes(needle)));
    return rowSort.apply(rows);
  });
  let allSelected = $derived(visible.length > 0 && visible.every((account) => selected.has(account.id)));


  function toggle(id: string) {
    const next = new Set(selected);
    if (next.has(id)) next.delete(id); else next.add(id);
    selected = next;
  }

  function toggleAll() {
    selected = allSelected ? new Set() : new Set(visible.map((account) => account.id));
  }

  async function remove() {
    deleting = true;
    try {
      const result = await withStepUp(() =>
        api.post<{ removed: number }>("/api/v1/sso/orphans/delete", { ids: [...selected] }));
      toasts.ok(t("sso.orphans.deleted", { count: result.removed }));
      confirmOpen = false;
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("sso.orphans.delete_failed"));
    } finally {
      deleting = false;
    }
  }

  const columns: [SortKey, string][] = [
    ["username", t("common.field.name")], ["email", t("common.field.email")], ["access_lost_reason", t("common.field.reason")],
    ["access_lost_at", t("sso.orphans.since")], ["last_login_at", t("users.field.last_sign_in")],
  ];
</script>

<Modal title={t("sso.orphans.title")} bind:open wide cancelLabel={t("common.action.close")} oncancel={() => (open = false)}>
  <div class="orphans" data-testid="sso-orphans-dialog">
    {#if loading}
      <LoadingState what={t("sso.orphans.accounts")} rows={3} />
    {:else if accounts.length === 0}
      <p class="muted" data-testid="sso-orphans-empty">{t("sso.orphans.empty")}</p>
    {:else}
      <div class="orphans-tools">
        <SearchField bind:value={filter} count={t("common.count_of", { shown: visible.length, total: accounts.length })} />
        <button type="button" class="btn danger" disabled={selected.size === 0} onclick={() => (confirmOpen = true)} data-testid="sso-orphans-delete">
          {selected.size ? t("common.action.delete_count", { count: selected.size }) : t("common.action.delete")}
        </button>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th class="pick"><input type="checkbox" checked={allSelected} onchange={toggleAll} aria-label={t("common.action.select_all")} /></th>
              {#each columns as [key, label] (key)}
                <SortHeader sort={rowSort} {key} {label} />
              {/each}
            </tr>
          </thead>
          <tbody>
            {#each visible as account (account.id)}
              <tr class="clickable" onclick={() => toggle(account.id)}>
                <td class="pick"><input type="checkbox" checked={selected.has(account.id)} onclick={(event) => event.stopPropagation()} onchange={() => toggle(account.id)} aria-label={t("common.action.select_named", { name: account.username })} /></td>
                <td><span class="cut" title={account.display_name}>{account.display_name || account.username}</span><span class="muted mono small">{account.username}</span></td>
                <td><span class="cut" title={account.email}>{account.email || "–"}</span></td>
                <td>{orphanReason(account.access_lost_reason)}</td>
                <td><TimeAgo value={account.access_lost_at} /></td>
                <td>{#if account.last_login_at}<TimeAgo value={account.last_login_at} />{:else}{t("common.state.never")}{/if}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </div>
</Modal>

<ConfirmDialog
  bind:open={confirmOpen}
  title={t("sso.orphans.delete")}
  facts={[[t("sso.orphans.accounts"), String(selected.size)], [t("common.state.kept"), t("sso.orphans.keeps_history")]]}
  confirmLabel={t("common.action.delete")}
  danger
  busy={deleting}
  onconfirm={remove}
  oncancel={() => (confirmOpen = false)}
/>

<style>
  .orphans { display: grid; gap: .9rem; }
  .orphans-tools { display: flex; gap: .75rem; align-items: center; justify-content: space-between; flex-wrap: wrap; }
  .pick { width: 2.2rem; }
  .clickable { cursor: pointer; }
  .cut { display: block; max-width: 16rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .small { font-size: 11.5px; display: block; }
</style>
