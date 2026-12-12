<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import SearchField from "$lib/components/SearchField.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import EmptyState from "$lib/components/EmptyState.svelte";
  import TimeAgo from "$lib/components/TimeAgo.svelte";
  import Modal from "$lib/components/Modal.svelte";
  import Field from "$lib/components/Field.svelte";
  import ConfirmDialog from "$lib/components/ConfirmDialog.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { t } from "$lib/i18n";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import { federationApi, type ACMEAccess, type ACMECredentialsResponse, type ACMEZoneOption } from "./federation.api";
  import { acmeCredentialsBlock } from "./acme";

  let accesses = $state<ACMEAccess[]>([]);
  let zoneOptions = $state<ACMEZoneOption[]>([]);
  let endpoint = $state("");
  let loading = $state(true);
  let busy = $state(false);
  let filter = $state("");

  let editOpen = $state(false);
  let editing = $state<ACMEAccess | null>(null);
  let formName = $state("");
  let formZones = $state(new Set<string>());
  let zoneFilter = $state("");

  // Credentials dialog: after creating, on demand from the list, after renewing.
  let resultOpen = $state(false);
  let resultTitle = $state("");
  let result = $state<{ id: string; name: string; username: string; password: string; endpoint: string } | null>(null);
  let resultBusy = $state(false);
  let renewOpen = $state(false);

  let revokeOpen = $state(false);
  let revokeTarget = $state<ACMEAccess | null>(null);

  let zoneNames = $derived(new Map(zoneOptions.map((zone) => [zone.id, zone.name])));

  function zoneLabel(id: string): string {
    return zoneNames.get(id) ?? t("acme.zone_removed");
  }

  function zonesText(access: ACMEAccess): string {
    return access.zone_ids.map(zoneLabel).sort((a, b) => a.localeCompare(b)).join(", ");
  }

  const sort = new TableSort<ACMEAccess>({
    name: (entry) => entry.name,
    username: (entry) => entry.username,
    zones: (entry) => zonesText(entry),
    created: (entry) => entry.created_at,
    used: (entry) => entry.last_used_at,
  }, "name", ["created", "used"]);

  let active = $derived(accesses.filter((entry) => !entry.revoked));
  let visible = $derived(sort.apply(active.filter((entry) => {
    const needle = filter.trim().toLowerCase();
    return !needle || [entry.name, entry.username, zonesText(entry), entry.created_by]
      .some((field) => field.toLowerCase().includes(needle));
  })));

  let pickableZones = $derived(zoneOptions.filter((zone) => {
    if (!zone.managed && !formZones.has(zone.id)) return false;
    const needle = zoneFilter.trim().toLowerCase();
    return !needle || zone.name.toLowerCase().includes(needle);
  }));

  let canSave = $derived(formName.trim() !== "" && formZones.size > 0 && !busy);

  async function load(showLoading = true) {
    if (showLoading) loading = true;
    try {
      const list = await federationApi.acmeAccess();
      accesses = list.accesses ?? [];
      zoneOptions = list.zones ?? [];
      endpoint = list.endpoint ?? "";
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("acme.error.load_failed"));
    } finally {
      if (showLoading) loading = false;
    }
  }

  $effect(() => {
    void load(true);
  });

  function openCreate() {
    editing = null;
    formName = "";
    formZones = new Set();
    zoneFilter = "";
    editOpen = true;
  }

  function openEdit(access: ACMEAccess) {
    editing = access;
    formName = access.name;
    formZones = new Set(access.zone_ids);
    zoneFilter = "";
    editOpen = true;
  }

  function toggleZone(id: string) {
    const next = new Set(formZones);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    formZones = next;
  }

  async function save() {
    if (!canSave) return;
    busy = true;
    try {
      if (editing) {
        await federationApi.updateACMEAccess(editing.id, formName.trim(), [...formZones]);
        toasts.ok(t("acme.message.updated"));
        editOpen = false;
      } else {
        const created = await federationApi.createACMEAccess(formName.trim(), [...formZones]);
        editOpen = false;
        showCredentials(t("acme.created_title"), created);
        toasts.ok(t("acme.message.created"));
      }
      await load(false);
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("acme.error.save_failed"));
    } finally {
      busy = false;
    }
  }

  async function revoke() {
    const target = revokeTarget;
    revokeOpen = false;
    revokeTarget = null;
    if (!target) return;
    try {
      await federationApi.revokeACMEAccess(target.id);
      toasts.ok(t("acme.message.revoked"));
      await load(false);
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("federation.error.revoke_failed"));
    }
  }

  function copy(value: string) {
    void navigator.clipboard.writeText(value).then(() => toasts.ok(t("common.message.copied")));
  }

  function closeResult() {
    resultOpen = false;
    result = null;
  }

  function showCredentials(title: string, data: ACMECredentialsResponse) {
    resultTitle = title;
    result = {
      id: data.access.id, name: data.access.name, username: data.access.username,
      password: data.password, endpoint: data.endpoint,
    };
    resultOpen = true;
  }

  async function openCredentials(access: ACMEAccess) {
    if (!access.password_stored) {
      resultTitle = t("acme.credentials_title");
      result = { id: access.id, name: access.name, username: access.username, password: "", endpoint };
      resultOpen = true;
      return;
    }
    try {
      showCredentials(t("acme.credentials_title"), await federationApi.showACMEPassword(access.id));
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("acme.error.load_failed"));
    }
  }

  async function renewPassword() {
    renewOpen = false;
    const target = result;
    if (!target) return;
    resultBusy = true;
    try {
      showCredentials(t("acme.renewed_title"), await federationApi.renewACMEPassword(target.id));
      toasts.ok(t("acme.message.renewed"));
      await load(false);
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("acme.error.save_failed"));
    } finally {
      resultBusy = false;
    }
  }
</script>

<div class="toolbar">
  <SearchField bind:value={filter} placeholder={t("acme.search")} />
  <span class="muted small">{t("common.count_of", { shown: visible.length, total: active.length })}</span>
</div>
<div class="list-primary-action">
  <button type="button" class="btn primary" onclick={openCreate} data-testid="acme-create">{t("acme.create")}</button>
  {#if endpoint}
    <span class="endpoint-line"><span class="muted small">{t("acme.field.endpoint")}</span><code class="mono">{endpoint}</code><button type="button" class="btn ghost small" onclick={() => copy(endpoint)}>{t("common.action.copy")}</button></span>
  {/if}
</div>

{#if loading}
  <LoadingState what={t("acme.title")} rows={3} />
{:else if active.length === 0}
  <EmptyState title={t("acme.empty")}>
    {#snippet actions()}
      <button type="button" class="btn primary" onclick={openCreate}>{t("acme.create")}</button>
    {/snippet}
  </EmptyState>
{:else}
  <div class="table-wrap">
    <table data-testid="acme-table">
      <thead>
        <tr>
          <SortHeader {sort} key="name" label={t("common.field.name")} />
          <SortHeader {sort} key="username" label={t("acme.field.username")} />
          <SortHeader {sort} key="zones" label={t("acme.field.zones")} />
          <SortHeader {sort} key="created" label={t("common.field.created_short")} />
          <SortHeader {sort} key="used" label={t("api_keys.field.last_used")} />
          <th class="right"></th>
        </tr>
      </thead>
      <tbody>
        {#each visible as access (access.id)}
          <tr class="clickable" onclick={() => openEdit(access)}>
            <td><div class="cell-primary">{access.name}</div><div class="cell-sub">{t("api_keys.created_by", { name: access.created_by || t("common.field.system") })}</div></td>
            <td class="mono">{access.username}</td>
            <td><div class="truncate zones-cell" title={zonesText(access)}>{zonesText(access)}</div></td>
            <td><TimeAgo value={access.created_at} /></td>
            <td><TimeAgo value={access.last_used_at} /></td>
            <td class="right action-cell" onclick={(event) => event.stopPropagation()}>
              <button type="button" class="btn secondary small" onclick={() => void openCredentials(access)} data-testid="acme-credentials">{t("acme.action.credentials")}</button>
              <button type="button" class="btn secondary small" onclick={() => openEdit(access)}>{t("common.action.edit")}</button>
              <button type="button" class="btn danger small" onclick={() => { revokeTarget = access; revokeOpen = true; }}>{t("common.action.revoke")}</button>
            </td>
          </tr>
        {:else}
          <tr><td colspan="6" class="muted">{t("common.search.no_matches_short")}</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

<Modal bind:open={editOpen} title={editing ? t("acme.edit_title") : t("acme.create_title")} size="m"
       confirmLabel={editing ? t("common.action.save") : t("common.action.create")} {busy}
       onconfirm={canSave ? save : undefined} oncancel={() => (editOpen = false)}>
  <Field label={t("common.field.name")}>
    <input type="text" bind:value={formName} maxlength="120" placeholder={t("acme.name_placeholder")} data-testid="acme-name" />
  </Field>
  {#if editing}
    <dl class="detail-list">
      <div><dt>{t("acme.field.username")}</dt><dd class="cred-row"><span class="mono">{editing.username}</span><button type="button" class="btn ghost small" onclick={() => { const target = editing; editOpen = false; if (target) void openCredentials(target); }}>{t("acme.action.credentials")}</button></dd></div>
      <div><dt>{t("acme.field.endpoint")}</dt><dd class="mono wrap">{endpoint}</dd></div>
    </dl>
  {/if}
  <div class="zone-head">
    <strong>{t("acme.field.zones")}</strong>
    <span class="muted small">{t("users.access.selected_count", { count: formZones.size })}</span>
  </div>
  <SearchField bind:value={zoneFilter} placeholder={t("zones.search.placeholder")} />
  <div class="zone-picker" data-testid="acme-zones">
    {#each pickableZones as zone (zone.id)}
      <label class="zone-choice">
        <input type="checkbox" checked={formZones.has(zone.id)} disabled={!zone.managed} onchange={() => toggleZone(zone.id)} />
        <span><strong>{zone.name}</strong>{#if !zone.managed}<small>{t("acme.zone_observed")}</small>{/if}</span>
      </label>
    {:else}
      <p class="muted small picker-empty">{t("users.access.no_matching_zone")}</p>
    {/each}
  </div>
</Modal>

<Modal bind:open={resultOpen} title={resultTitle} size="m" cancelLabel={t("common.action.close")} oncancel={closeResult}>
  {#if result}
    <dl class="detail-list credential-list">
      <div><dt>{t("acme.field.endpoint")}</dt><dd><code class="mono wrap">{result.endpoint}</code><button type="button" class="btn ghost small" onclick={() => copy(result?.endpoint ?? "")}>{t("common.action.copy")}</button></dd></div>
      <div><dt>{t("acme.field.username")}</dt><dd><code class="mono">{result.username}</code><button type="button" class="btn ghost small" onclick={() => copy(result?.username ?? "")}>{t("common.action.copy")}</button></dd></div>
      <div><dt>{t("acme.field.password")}</dt><dd>
        {#if result.password}
          <code class="mono wrap" data-testid="acme-password">{result.password}</code><button type="button" class="btn ghost small" onclick={() => copy(result?.password ?? "")}>{t("common.action.copy")}</button>
        {:else}
          <span class="muted" data-testid="acme-password-missing">{t("acme.password_not_stored")}</span>
        {/if}
      </dd></div>
    </dl>
    {#if result.password}
      <div class="npm-head">
        <strong>{t("acme.field.npm")}</strong>
        <button type="button" class="btn secondary small" onclick={() => copy(acmeCredentialsBlock(result!))}>{t("common.action.copy")}</button>
      </div>
      <pre class="npm-block" data-testid="acme-npm-block">{acmeCredentialsBlock(result)}</pre>
    {/if}
    <div class="renew-line">
      <button type="button" class="btn secondary small" disabled={resultBusy} onclick={() => { resultOpen = false; renewOpen = true; }} data-testid="acme-renew">{t("acme.action.renew_password")}</button>
    </div>
  {/if}
</Modal>

<ConfirmDialog bind:open={renewOpen} title={t("acme.renew.title")} danger confirmLabel={t("acme.action.renew_password")}
  facts={[[t("common.field.name"), result?.name ?? ""], [t("common.field.consequence"), t("acme.renew.effect")]]}
  onconfirm={() => void renewPassword()} oncancel={() => { renewOpen = false; resultOpen = result !== null; }} />

<ConfirmDialog bind:open={revokeOpen} title={t("acme.revoke.title")} danger confirmLabel={t("common.action.revoke")}
  facts={[[t("common.field.name"), revokeTarget?.name ?? ""], [t("common.field.consequence"), t("acme.revoke.effect")], [t("common.state.kept"), t("acme.revoke.keeps")]]}
  onconfirm={() => void revoke()} oncancel={() => { revokeOpen = false; revokeTarget = null; }} />

<style>
  .endpoint-line { display: inline-flex; align-items: center; gap: .55rem; min-width: 0; }
  .endpoint-line code { overflow-wrap: anywhere; }
  .zones-cell { max-width: 24rem; }
  .zone-head { display: flex; justify-content: space-between; align-items: end; margin: 1rem 0 .5rem; }
  .zone-picker {
    display: grid;
    margin-top: .65rem;
    height: 16rem;
    overflow: auto;
    align-content: start;
    border: 1px solid var(--border);
    border-radius: .55rem;
    background: var(--surface);
  }
  .zone-choice {
    display: flex;
    align-items: center;
    gap: .65rem;
    min-height: 2.45rem;
    padding: .42rem .7rem;
    border-bottom: 1px solid var(--border);
    cursor: pointer;
  }
  .zone-choice:last-child { border-bottom: 0; }
  .zone-choice:hover { color: var(--accent); }
  .zone-choice input { margin: 0; }
  .zone-choice span { display: flex; align-items: baseline; gap: .55rem; min-width: 0; }
  .zone-choice strong { font-weight: 600; }
  .zone-choice small { color: var(--muted); }
  .picker-empty { padding: .7rem; margin: 0; }
  .credential-list dd { display: flex; align-items: center; gap: .55rem; justify-content: space-between; }
  .credential-list code { overflow-wrap: anywhere; user-select: all; }
  .cred-row { display: flex; align-items: center; justify-content: space-between; gap: .55rem; }
  .renew-line { display: flex; justify-content: flex-end; margin-top: 1rem; }
  .npm-head { display: flex; justify-content: space-between; align-items: center; margin: 1.1rem 0 .5rem; }
  .npm-block {
    margin: 0;
    padding: .8rem 1rem;
    border: 1px solid var(--border);
    border-radius: .55rem;
    background: var(--surface-sunken);
    font-family: var(--font-mono, monospace);
    font-size: .82rem;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    user-select: all;
  }
</style>
