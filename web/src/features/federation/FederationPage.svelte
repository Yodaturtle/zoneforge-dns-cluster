<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import SearchField from "$lib/components/SearchField.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { toneRank } from "$lib/table/sort";
  import { t } from "$lib/i18n";
  import type { Tone } from "$lib/formatting/status";
  import PageHeader from "$lib/components/PageHeader.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import StatusBadge from "$lib/components/StatusBadge.svelte";
  import TimeAgo from "$lib/components/TimeAgo.svelte";
  import ConfirmDialog from "$lib/components/ConfirmDialog.svelte";
  import Tabs from "$lib/components/Tabs.svelte";
  import ACMEAccessTab from "./ACMEAccessTab.svelte";
  import { router } from "$lib/navigation/router.svelte";
  import { autoRefresh } from "$lib/stores/autorefresh.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import {
    federationApi,
    type APIKey,
    type FederationConnection,
    type FederationCredential,
    type FederationMeta,
    type FederationQueueEntry,
  } from "./federation.api";

  interface Props { tab?: string; }
  let { tab = "overview" }: Props = $props();

  const tabs = [
    { id: "overview", label: t("nav.overview") },
    { id: "incoming", label: t("connections.tab.incoming") },
    { id: "outgoing", label: t("connections.tab.outgoing") },
    { id: "acme", label: t("connections.tab.acme") },
  ];

  const scopeLabels: Record<string, string> = {
    "zone.read": t("api_keys.scope.zones_read"),
    "zone.write": t("api_keys.scope.zones_manage"),
    "zone.create": t("api_keys.scope.zones_create"),
    "zone.delete": t("api_keys.scope.zones_delete"),
    "record.write": t("api_keys.scope.records_write"),
    "dnssec.manage": t("api_keys.scope.dnssec_manage"),
    "node.read": t("api_keys.scope.nodes_read"),
    "node.manage": t("api_keys.scope.nodes_manage"),
    "cluster.read": t("api_keys.scope.clusters_read"),
    "cluster.manage": t("api_keys.scope.clusters_manage"),
    "audit.read": t("api_keys.scope.audit_read"),
    "operation.read": t("api_keys.scope.operations_read"),
  };

  let meta = $state<FederationMeta | null>(null);
  let credentials = $state<FederationCredential[]>([]);
  let connections = $state<FederationConnection[]>([]);
  let queue = $state<FederationQueueEntry[]>([]);
  let apiKeys = $state<APIKey[]>([]);
  let availableScopes = $state<string[]>([]);
  let loading = $state(true);
  let busy = $state(false);
  let probing = $state(false);

  let credentialName = $state("");
  let newSecret = $state("");
  let connectionName = $state("");
  let connectionUrl = $state("");
  let connectionSecret = $state("");
  let apiKeyName = $state("");
  let apiKeyScopes = $state<string[]>(["zone.read"]);
  let newAPIKeySecret = $state("");

  let revokeId = $state("");
  let revokeOpen = $state(false);
  let apiKeyRevokeId = $state("");
  let apiKeyRevokeOpen = $state(false);
  let deleteId = $state("");
  let deleteOpen = $state(false);

  let filter = $state("");

  function matches(...fields: (string | undefined | null)[]): boolean {
    const needle = filter.trim().toLowerCase();
    return !needle || fields.some((field) => (field ?? "").toLowerCase().includes(needle));
  }

  const credentialSort = new TableSort<FederationCredential>({
    name: (entry) => entry.name,
    peer: (entry) => entry.peer_name,
    key: (entry) => entry.visible,
    used: (entry) => entry.last_used_at,
  }, "name", ["used"]);
  const apiKeySort = new TableSort<APIKey>({
    name: (entry) => entry.name,
    scopes: (entry) => entry.scopes.join(" "),
    key: (entry) => entry.visible,
    created: (entry) => entry.created_at,
    used: (entry) => entry.last_used_at,
  }, "name", ["created", "used"]);
  const connectionSort = new TableSort<FederationConnection>({
    name: (entry) => entry.display_name,
    status: (entry) => toneRank(connectionStatus(entry).tone),
    version: (entry) => entry.remote_version,
    contact: (entry) => entry.last_success_at,
    cascade: (entry) => entry.allow_cascade,
  }, "name", ["contact"]);
  const queueSort = new TableSort<FederationQueueEntry>({
    status: (entry) => entry.status,
    actor: (entry) => entry.actor?.display_name || entry.actor?.username,
    operation: (entry) => entry.operation,
    object: (entry) => entry.remote_object_id,
    created: (entry) => entry.created_at,
    result: (entry) => entry.result,
  }, "created", ["created"]);

  let activeCredentials = $derived(credentialSort.apply(credentials.filter((entry) => !entry.revoked
    && matches(entry.name, entry.peer_name, entry.peer_instance_uuid, entry.visible))));
  let activeAPIKeys = $derived(apiKeySort.apply(apiKeys.filter((entry) => !entry.revoked
    && matches(entry.name, entry.created_by, entry.visible, ...entry.scopes))));
  let visibleConnections = $derived(connectionSort.apply(connections.filter((entry) =>
    matches(entry.display_name, entry.base_url, entry.remote_version))));
  let visibleQueue = $derived(queueSort.apply(queue.filter((entry) =>
    matches(entry.status, entry.operation, entry.remote_object_id, entry.result,
      entry.actor?.display_name, entry.actor?.username))));
  let connectedCount = $derived(connections.filter((entry) => entry.status === "connected" || entry.status === "online").length);
  let problemConnections = $derived(connections.filter((entry) => entry.status === "offline" || entry.status === "invalid" || entry.status === "error").length);
  let queuedCount = $derived(queue.filter((entry) => entry.status === "queued").length);

  async function load(showLoading = true) {
    if (showLoading) loading = true;
    try {
      const keyResult = await federationApi.apiKeys();
      [meta, credentials, connections, queue] = await Promise.all([
        federationApi.meta(),
        federationApi.credentials(),
        federationApi.connections(),
        federationApi.queue(),
      ]);
      apiKeys = keyResult.keys ?? [];
      availableScopes = keyResult.available_scopes ?? [];
    } finally {
      if (showLoading) loading = false;
    }
  }

  async function probeConnections() {
    if (probing || connections.length === 0) return;
    probing = true;
    try {
      connections = await federationApi.probeConnections();
    } catch {
      // The cached list remains usable; the next automatic refresh retries.
    } finally {
      probing = false;
    }
  }

  $effect(() => {
    void load(true).then(() => void probeConnections());
  });

  autoRefresh(() => {
    void load(false).then(() => void probeConnections());
  }, { seconds: 30 });

  async function createCredential() {
    if (!credentialName.trim()) return;
    busy = true;
    try {
      const result = await federationApi.createCredential(credentialName.trim());
      newSecret = result.secret;
      credentialName = "";
      toasts.ok(t("federation.access.created"));
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("federation.access.create_failed"));
    } finally {
      busy = false;
    }
  }

  async function createConnection() {
    if (!connectionName.trim() || !connectionUrl.trim() || !connectionSecret.trim()) return;
    busy = true;
    try {
      const result = await federationApi.createConnection(connectionName.trim(), connectionUrl.trim(), connectionSecret.trim());
      connectionName = "";
      connectionUrl = "";
      connectionSecret = "";
      toasts.ok(result.warning || t("federation.message.connected"));
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("federation.error.connect_failed"));
    } finally {
      busy = false;
    }
  }

  async function createAPIKey() {
    if (!apiKeyName.trim() || apiKeyScopes.length === 0) return;
    busy = true;
    try {
      const result = await federationApi.createAPIKey(apiKeyName.trim(), apiKeyScopes);
      newAPIKeySecret = result.secret;
      apiKeyName = "";
      apiKeyScopes = ["zone.read"];
      toasts.ok(t("api_keys.message.created"));
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("api_keys.error.create_failed"));
    } finally {
      busy = false;
    }
  }

  function toggleScope(scope: string, enabled: boolean) {
    apiKeyScopes = enabled
      ? Array.from(new Set([...apiKeyScopes, scope]))
      : apiKeyScopes.filter((entry) => entry !== scope);
  }

  async function refreshConnection(id: string) {
    busy = true;
    try {
      await federationApi.refreshConnection(id);
      toasts.ok(t("federation.message.refreshed"));
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("federation.error.refresh_failed"));
    } finally {
      busy = false;
    }
  }

  async function setCascade(connection: FederationConnection, allow: boolean) {
    try {
      await federationApi.setCascade(connection.id, allow);
      connection.allow_cascade = allow;
      toasts.ok(t("federation.message.cascade_updated"));
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("federation.error.setting_failed"));
      await load();
    }
  }

  function connectionStatus(connection: FederationConnection): { label: string; tone: Tone } {
    if (probing && (connection.status === "online" || connection.status === "connected")) {
      return { label: t("common.state.checking"), tone: "warn" };
    }
    if (connection.status === "online" || connection.status === "connected") {
      return { label: t("common.state.connected"), tone: "ok" };
    }
    if (connection.status === "offline") {
      const last = Date.parse(connection.last_success_at || "");
      const offlineFor = Number.isFinite(last) ? Date.now() - last : Number.POSITIVE_INFINITY;
      return offlineFor >= 15 * 60 * 1000
        ? { label: t("common.state.offline"), tone: "critical" }
        : { label: t("common.state.unreachable"), tone: "warn" };
    }
    if (connection.status === "revoked") return { label: t("common.action.revoke"), tone: "critical" };
    if (connection.status === "invalid") return { label: t("common.state.invalid"), tone: "critical" };
    if (connection.status === "error") return { label: t("common.state.error"), tone: "critical" };
    return { label: connection.status || t("common.state.unknown"), tone: "neutral" };
  }
</script>

<PageHeader title={t("nav.connections")} subtitle={t("federation.subtitle")} />

<div class="page-body federation-page">
  <Tabs {tabs} active={tab} onselect={(id) => router.go(`/connections/${id}`)} />

  {#if tab === "acme"}
    <ACMEAccessTab />
  {:else if loading}
    <LoadingState what={t("nav.connections")} rows={6} />
  {:else if tab === "overview"}
    <div class="metrics connection-metrics">
      <div class="metric"><div class="metric-value">{activeCredentials.length}</div><div class="metric-label">{t("connections.tab.incoming")}</div></div>
      <div class="metric"><div class="metric-value">{connections.length}</div><div class="metric-label">{t("connections.tab.outgoing")}</div><div class="metric-detail">{t("federation.connected_count", { count: connectedCount })}</div></div>
      <div class="metric" class:warn={problemConnections > 0}><div class="metric-value">{problemConnections}</div><div class="metric-label">{t("federation.connection_problems")}</div></div>
      <div class="metric" class:warn={queuedCount > 0}><div class="metric-value">{queuedCount}</div><div class="metric-label">{t("federation.pending_offline_changes")}</div></div>
    </div>

    {#if meta}
      <section class="section">
        <div class="section-head"><div><h2>{t("federation.this_instance")}</h2><p class="section-description">{t("federation.instance_id_hint")}</p></div></div>
        <div class="card meta-card">
          <dl class="detail-list">
            <div><dt>{t("federation.field.instance_name")}</dt><dd>{meta.instance_name}</dd></div>
            <div><dt>{t("federation.field.instance_uuid")}</dt><dd class="mono">{meta.instance_uuid}</dd></div>
            <div><dt>{t("federation.field.protocol")}</dt><dd>{t("federation.protocol_version", { version: meta.protocol_version })}</dd></div>
            <div><dt>{t("federation.field.zoneforge_version")}</dt><dd class="mono">{meta.version}</dd></div>
            <div><dt>{t("federation.field.api_functions")}</dt><dd>{meta.capabilities.join(", ") || "—"}</dd></div>
          </dl>
        </div>
      </section>
    {/if}

    <section class="section">
      <div class="section-head"><div><h2>{t("federation.overview.title")}</h2></div></div>
      <div class="card guidance-card">
        <p><strong>{t("federation.overview.incoming")}</strong> {t("federation.overview.incoming_detail")}</p>
        <p><strong>{t("federation.overview.outgoing")}</strong> {t("federation.overview.outgoing_detail")}</p>
        <p><strong>{t("federation.overview.api_keys")}</strong> {t("federation.overview.api_keys_detail")}</p>
        <p><strong>{t("connections.tab.acme")}</strong> {t("federation.overview.acme_detail")}</p>
        <p>{t("federation.overview.remote_users")} <strong>{t("nav.users")}</strong> {t("federation.overview.remote_users_where")}</p>
      </div>
    </section>

  {:else if tab === "incoming"}
    <div class="toolbar"><SearchField bind:value={filter} placeholder={t("common.search.placeholder")} /></div>
    <section class="section">
      <div class="section-head"><div><h2>{t("federation.incoming.title")}</h2><p class="section-description">{t("federation.incoming.subtitle")}</p></div></div>
      <div class="card form-card credential-form">
        <label><span>{t("common.field.label")}</span><input bind:value={credentialName} placeholder={t("federation.incoming.name_placeholder")} /></label>
        <button type="button" class="btn primary" disabled={busy || !credentialName.trim()} onclick={createCredential}>{t("federation.access.create")}</button>
      </div>

      {#if newSecret}
        <div class="message warn secret-box">
          <strong>{t("federation.access.copy_now")}</strong>
          <div class="secret-row"><code>{newSecret}</code><button type="button" class="btn secondary small" onclick={() => void navigator.clipboard.writeText(newSecret)}>{t("common.action.copy")}</button></div>
        </div>
      {/if}

      <div class="table-wrap spaced-table">
        <table>
          <thead>
            <tr>
              <SortHeader sort={credentialSort} key="name" label={t("common.field.name")} />
              <SortHeader sort={credentialSort} key="peer" label={t("federation.field.counterpart")} />
              <SortHeader sort={credentialSort} key="key" label={t("terms.key")} />
              <SortHeader sort={credentialSort} key="used" label={t("federation.field.last_used")} />
              <th class="right"></th>
            </tr>
          </thead>
          <tbody>
            {#each activeCredentials as credential (credential.id)}
              <tr>
                <td>{credential.name}</td>
                <td>{credential.peer_name || t("federation.access.not_bound")}<div class="cell-sub mono">{credential.peer_instance_uuid || "—"}</div></td>
                <td class="mono">{credential.visible}</td>
                <td><TimeAgo value={credential.last_used_at} /></td>
                <td class="right"><button type="button" class="btn danger small" onclick={() => { revokeId = credential.id; revokeOpen = true; }}>{t("common.action.revoke")}</button></td>
              </tr>
            {:else}
              <tr><td colspan="5" class="muted">{t("federation.incoming.empty")}</td></tr>
            {/each}
          </tbody>
        </table>
      </div>
      <p class="section-description remote-user-note">{t("federation.incoming.users_hint")}</p>
    </section>

    <section class="section">
      <div class="section-head"><div><h2>{t("federation.overview.api_keys")}</h2><p class="section-description">{t("api_keys.subtitle")}</p></div></div>
      <div class="card api-key-form">
        <label><span>{t("common.field.name")}</span><input bind:value={apiKeyName} placeholder={t("api_keys.name_placeholder")} /></label>
        <fieldset>
          <legend>{t("api_keys.field.scopes")}</legend>
          <div class="scope-grid">
            {#each availableScopes as scope (scope)}
              <label class="scope-option">
                <input type="checkbox" checked={apiKeyScopes.includes(scope)} onchange={(event) => toggleScope(scope, event.currentTarget.checked)} />
                <span><strong>{scopeLabels[scope] ?? scope}</strong><small class="mono">{scope}</small></span>
              </label>
            {/each}
          </div>
        </fieldset>
        <div class="form-actions"><button type="button" class="btn primary" disabled={busy || !apiKeyName.trim() || apiKeyScopes.length === 0} onclick={createAPIKey}>{t("api_keys.create")}</button></div>
      </div>

      {#if newAPIKeySecret}
        <div class="message warn secret-box">
          <strong>{t("api_keys.copy_now")}</strong>
          <div class="secret-row"><code>{newAPIKeySecret}</code><button type="button" class="btn secondary small" onclick={() => void navigator.clipboard.writeText(newAPIKeySecret)}>{t("common.action.copy")}</button></div>
        </div>
      {/if}

      <div class="table-wrap spaced-table">
        <table>
          <thead>
            <tr>
              <SortHeader sort={apiKeySort} key="name" label={t("common.field.name")} />
              <SortHeader sort={apiKeySort} key="scopes" label={t("api_keys.field.scopes")} />
              <SortHeader sort={apiKeySort} key="key" label={t("terms.key")} />
              <SortHeader sort={apiKeySort} key="created" label={t("common.field.created_short")} />
              <SortHeader sort={apiKeySort} key="used" label={t("api_keys.field.last_used")} />
              <th class="right"></th>
            </tr>
          </thead>
          <tbody>
            {#each activeAPIKeys as key (key.id)}
              <tr>
                <td><div class="cell-primary">{key.name}</div><div class="cell-sub">{t("api_keys.created_by", { name: key.created_by || t("common.field.system") })}</div></td>
                <td><div class="scope-list">{#each key.scopes as scope (scope)}<code>{scope}</code>{/each}</div></td>
                <td class="mono">{key.visible}</td>
                <td><TimeAgo value={key.created_at} /></td>
                <td><TimeAgo value={key.last_used_at} /></td>
                <td class="right"><button type="button" class="btn danger small" onclick={() => { apiKeyRevokeId = key.id; apiKeyRevokeOpen = true; }}>{t("common.action.revoke")}</button></td>
              </tr>
            {:else}
              <tr><td colspan="6" class="muted">{t("api_keys.empty")}</td></tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>

  {:else}
    <div class="toolbar"><SearchField bind:value={filter} placeholder={t("common.search.placeholder")} /></div>
    <section class="section">
      <div class="section-head"><div><h2>{t("connections.tab.outgoing")}</h2><p class="section-description">{t("federation.outgoing.subtitle")}</p></div></div>
      <div class="card form-card">
        <div class="form-grid">
          <label><span>{t("users.field.display_name")}</span><input bind:value={connectionName} placeholder={t("federation.outgoing.name_placeholder")} /></label>
          <label><span>{t("federation.field.https_address")}</span><input bind:value={connectionUrl} placeholder={t("example.instance_url")} /></label>
          <label><span>{t("federation.field.connection_key")}</span><input type="password" bind:value={connectionSecret} autocomplete="off" placeholder={t("example.connection_key")} /></label>
        </div>
        <div class="form-actions"><button type="button" class="btn primary" disabled={busy || !connectionName.trim() || !connectionUrl.trim() || !connectionSecret.trim()} onclick={createConnection}>{t("federation.action.connect")}</button></div>
      </div>

      {#if connections.length === 0}
        <div class="card empty-card spaced-table">{t("federation.outgoing.empty")}</div>
      {:else}
        <div class="table-wrap spaced-table">
          <table>
            <thead>
              <tr>
                <SortHeader sort={connectionSort} key="name" label={t("federation.field.instance")} />
                <SortHeader sort={connectionSort} key="status" label={t("common.field.status")} />
                <SortHeader sort={connectionSort} key="version" label={t("common.field.version")} />
                <SortHeader sort={connectionSort} key="contact" label={t("federation.field.last_contact")} />
                <SortHeader sort={connectionSort} key="cascade" label={t("federation.field.cascade")} />
                <th class="right">{t("common.field.actions")}</th>
              </tr>
            </thead>
            <tbody>
              {#each visibleConnections as connection (connection.id)}
                {@const presentation = connectionStatus(connection)}
                <tr>
                  <td><div class="cell-primary">{connection.display_name}</div><div class="cell-sub mono">{connection.base_url}</div></td>
                  <td><StatusBadge label={presentation.label} tone={presentation.tone} title={connection.last_error || undefined} /></td>
                  <td><span class="mono">{connection.remote_version || "—"}</span><div class="cell-sub">{t("federation.protocol_named", { version: connection.protocol_version })}</div></td>
                  <td><TimeAgo value={connection.last_success_at} /></td>
                  <td><label class="checkbox compact-check"><input type="checkbox" checked={connection.allow_cascade} onchange={(event) => void setCascade(connection, event.currentTarget.checked)} /><span>{t("federation.state.allowed")}</span></label></td>
                  <td class="right action-cell">
                    <button type="button" class="btn ghost small" disabled={busy} onclick={() => void refreshConnection(connection.id)}>{t("common.action.refresh")}</button>
                    <button type="button" class="btn danger small" onclick={() => { deleteId = connection.id; deleteOpen = true; }}>{t("federation.action.disconnect")}</button>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>

    <section class="section">
      <div class="section-head"><div><h2>{t("federation.offline.title")}</h2><p class="section-description">{t("federation.offline.subtitle")}</p></div></div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <SortHeader sort={queueSort} key="status" label={t("common.field.status")} />
              <SortHeader sort={queueSort} key="actor" label={t("nav.users")} />
              <SortHeader sort={queueSort} key="operation" label={t("federation.field.operation")} />
              <SortHeader sort={queueSort} key="object" label={t("audit.field.object")} />
              <SortHeader sort={queueSort} key="created" label={t("common.field.created_short")} />
              <SortHeader sort={queueSort} key="result" label={t("common.field.result")} />
            </tr>
          </thead>
          <tbody>
            {#each visibleQueue as item (item.id)}
              <tr><td><StatusBadge label={item.status} tone={item.status === "queued" ? "warn" : item.status === "applied" ? "ok" : "neutral"} /></td><td>{item.actor?.display_name || item.actor?.username || "—"}</td><td class="mono">{item.operation}</td><td class="mono">{item.remote_object_id}</td><td><TimeAgo value={item.created_at} /></td><td>{item.result || "—"}</td></tr>
            {:else}
              <tr><td colspan="6" class="muted">{t("federation.offline.empty")}</td></tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>
  {/if}
</div>

<ConfirmDialog bind:open={revokeOpen} title={t("federation.access.revoke_title")} danger confirmLabel={t("common.action.revoke")} facts={[[t("common.field.consequence"), t("federation.access.revoke_effect")], [t("common.state.kept"), t("federation.access.revoke_keeps")]]} onconfirm={() => { const id = revokeId; revokeOpen = false; revokeId = ""; void federationApi.revokeCredential(id).then(() => { toasts.ok(t("federation.access.revoked")); return load(); }).catch((error) => toasts.error(error instanceof Error ? error.message : t("federation.error.revoke_failed"))); }} oncancel={() => { revokeOpen = false; revokeId = ""; }} />

<ConfirmDialog bind:open={apiKeyRevokeOpen} title={t("api_keys.revoke.title")} danger confirmLabel={t("common.action.revoke")} facts={[[t("common.field.consequence"), t("api_keys.revoke.effect")], [t("common.state.kept"), t("api_keys.revoke.keeps")]]} onconfirm={() => { const id = apiKeyRevokeId; apiKeyRevokeOpen = false; apiKeyRevokeId = ""; void federationApi.revokeAPIKey(id).then(() => { toasts.ok(t("api_keys.message.revoked")); return load(); }).catch((error) => toasts.error(error instanceof Error ? error.message : t("federation.error.revoke_failed"))); }} oncancel={() => { apiKeyRevokeOpen = false; apiKeyRevokeId = ""; }} />

<ConfirmDialog bind:open={deleteOpen} title={t("federation.disconnect.title")} danger confirmLabel={t("federation.disconnect.action")} facts={[[t("federation.disconnect.important"), t("federation.disconnect.confirm_required")], [t("federation.disconnect.offline_not_deleted"), t("federation.disconnect.offline_kept")], [t("common.state.kept"), t("federation.disconnect.audit_kept")]]} onconfirm={() => { const id = deleteId; deleteOpen = false; deleteId = ""; void federationApi.deleteConnection(id).then(() => { toasts.ok(t("federation.message.disconnected")); return load(); }).catch((error) => toasts.error(error instanceof Error ? error.message : t("federation.error.disconnect_not_confirmed"))); }} oncancel={() => { deleteOpen = false; deleteId = ""; }} />

<style>
  .federation-page { display: grid; align-content: start; }
  .connection-metrics { margin-bottom: .2rem; }
  .form-card { display: grid; gap: 1rem; }
  .form-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 1rem; }
  label { display: grid; gap: .4rem; }
  label > span { font-size: .82rem; color: var(--text-muted); }
  .form-actions { display: flex; justify-content: flex-end; }
  .credential-form { grid-template-columns: minmax(16rem, 1fr) auto; align-items: end; }
  .secret-box { margin-top: 1rem; }
  .secret-row { display: flex; gap: .75rem; align-items: center; margin-top: .75rem; }
  .secret-row code { flex: 1; overflow-wrap: anywhere; user-select: all; }
  .action-cell { white-space: nowrap; }
  .action-cell .btn + .btn { margin-left: .4rem; }
  .compact-check { justify-content: start; }
  .empty-card { color: var(--text-muted); }
  .spaced-table { margin-top: 1rem; }
  .remote-user-note { margin-top: .7rem; }
  .guidance-card { display: grid; gap: .55rem; max-width: 80rem; }
  .guidance-card p { margin: 0; }
  .api-key-form { display: grid; gap: 1rem; }
  fieldset { border: 0; margin: 0; padding: 0; }
  legend { font-size: .82rem; color: var(--text-muted); margin-bottom: .55rem; }
  .scope-grid { display: grid; grid-template-columns: 1fr; gap: 0; border: 1px solid var(--border); border-radius: var(--radius); overflow: hidden; }
  .scope-option { display: flex; align-items: center; gap: .65rem; padding: .48rem .7rem; border-bottom: 1px solid var(--border); cursor: pointer; }
  .scope-option:last-child { border-bottom: 0; }
  .scope-option:hover { color: var(--accent); }
  .scope-option > span { display: flex; align-items: baseline; gap: .6rem; color: var(--text); }
  .scope-option small { color: var(--text-muted); font-size: 11px; }
  .scope-list { display: flex; gap: .3rem; flex-wrap: wrap; }
  .scope-list code { font-size: 11px; white-space: nowrap; }
  @media (max-width: 900px) {
    .form-grid { grid-template-columns: 1fr; }
    .credential-form { grid-template-columns: 1fr; }
    .secret-row { align-items: stretch; flex-direction: column; }
  }
</style>
