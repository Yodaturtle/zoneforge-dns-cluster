<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { t } from "$lib/i18n";
  import type { Node } from "$lib/api/types";
  import { api, download } from "$lib/api/client";
  import { toasts } from "$lib/stores/toasts.store.svelte";

  import StatusBadge from "$lib/components/StatusBadge.svelte";
  import SearchField from "$lib/components/SearchField.svelte";
  import TimeAgo from "$lib/components/TimeAgo.svelte";
  import EmptyState from "$lib/components/EmptyState.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import ConfirmDialog from "$lib/components/ConfirmDialog.svelte";
  import CertificateModal from "./CertificateModal.svelte";
  import { certificateDownloadUrl, deleteCertificate, listCertificates, type Certificate } from "./infrastructure.api";

  interface Props { nodes: Node[]; }
  interface Setting { key: string; value: string; }
  interface HostOverride { hostname: string; address: string; }

  let { nodes }: Props = $props();
  const HOST_OVERRIDES_KEY = "network.host_overrides";
  let certificates = $state<Certificate[]>([]);
  let hosts = $state<HostOverride[]>([]);
  let originalHosts = $state("[]");
  let loading = $state(true);
  let createOpen = $state(false);
  let deleting = $state<Certificate | null>(null);
  let busy = $state(false);
  let filter = $state("");
  let hostFilter = $state("");

  function parseHosts(value: string): HostOverride[] {
    try {
      const parsed = JSON.parse(value) as HostOverride[];
      return Array.isArray(parsed) ? parsed.map((entry) => ({ hostname: entry.hostname ?? "", address: entry.address ?? "" })) : [];
    } catch { return []; }
  }

  function canonicalHosts(entries: HostOverride[]): string {
    return JSON.stringify(entries.map((entry) => ({
      hostname: entry.hostname.trim().replace(/\.$/, "").toLowerCase(), address: entry.address.trim(),
    })).filter((entry) => entry.hostname || entry.address).sort((a, b) => a.hostname.localeCompare(b.hostname)));
  }

  const certificateSort = new TableSort<Certificate>({
    name: (entry) => entry.name,
    names: (entry) => entry.names.join(", "),
    expires: (entry) => entry.expires_in_days,
  }, "name");

  let visible = $derived.by(() => {
    const needle = filter.trim().toLowerCase();
    if (!needle) return certificateSort.apply(certificates);
    return certificateSort.apply(certificates.filter((entry) => entry.name.toLowerCase().includes(needle)
      || entry.names.some((name) => name.toLowerCase().includes(needle))
      || entry.fingerprint.toLowerCase().includes(needle)));
  });

  let visibleHosts = $derived.by(() => {
    const needle = hostFilter.trim().toLowerCase();
    if (!needle) return hosts.map((entry, index) => ({ entry, index }));
    return hosts.map((entry, index) => ({ entry, index })).filter(({ entry }) =>
      entry.hostname.toLowerCase().includes(needle) || entry.address.toLowerCase().includes(needle));
  });

  let hostsDirty = $derived(originalHosts !== canonicalHosts(hosts));

  async function load() {
    loading = true;
    try {
      const [certs, result] = await Promise.all([
        listCertificates(), api.get<{ settings: Setting[] }>("/api/v1/settings"),
      ]);
      certificates = certs;
      const setting = (result.settings ?? []).find((entry) => entry.key === HOST_OVERRIDES_KEY);
      originalHosts = setting?.value ?? "[]";
      hosts = parseHosts(originalHosts);
    } finally { loading = false; }
  }

  $effect(() => { void load(); });

  function expiry(entry: Certificate): { label: string; tone: "ok" | "warn" | "critical" } {
    if (entry.expires_in_days < 0) return { label: t("certificates.state.expired"), tone: "critical" };
    if (entry.expires_in_days < 30) return { label: t("certificates.state.days_left", { days: entry.expires_in_days }), tone: "warn" };
    return { label: entry.not_after.slice(0, 10), tone: "ok" };
  }

  async function remove() {
    if (!deleting) return;
    busy = true;
    try { await deleteCertificate(deleting.id); deleting = null; toasts.ok(t("certificates.message.deleted")); await load(); }
    catch (error) { toasts.error(error instanceof Error ? error.message : t("certificates.error.delete_failed")); }
    finally { busy = false; }
  }

  async function saveHosts() {
    busy = true;
    try {
      await api.put("/api/v1/settings", { [HOST_OVERRIDES_KEY]: canonicalHosts(hosts) });
      toasts.ok(t("hostmap.message.saved"));
      await load();
    } catch (error) { toasts.error(error instanceof Error ? error.message : t("hostmap.error.save_failed")); }
    finally { busy = false; }
  }
</script>

<section class="section api-tls-section">
  <div class="section-head"><div><h2>{t("certificates.title")}</h2><p class="section-description">{t("certificates.subtitle")}</p></div></div>

  {#if loading}
    <LoadingState what={t("infrastructure.tab.api_security")} rows={3} />
  {:else}
    <SearchField bind:value={filter} placeholder={t("certificates.search")}
               count={t("common.count_of", { shown: visible.length, total: certificates.length })} />
    <div class="list-primary-action"><button type="button" class="btn primary" onclick={() => (createOpen = true)}>{t("certificates.action.create")}</button></div>

    {#if certificates.length === 0}
      <EmptyState title={t("certificates.empty")} description={t("certificates.empty_hint")} />
    {:else if visible.length === 0}
      <EmptyState title={t("certificates.no_match", { filter: filter.trim() })} />
    {:else}
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <SortHeader sort={certificateSort} key="name" label={t("common.field.name")} />
              <SortHeader sort={certificateSort} key="names" label={t("certificates.field.valid_for")} />
              <SortHeader sort={certificateSort} key="expires" label={t("certificates.field.expires")} />
              <th class="right"></th>
            </tr>
          </thead>
          <tbody>{#each visible as entry (entry.id)}{@const state = expiry(entry)}
            <tr><td><div class="cell-primary">{entry.name}</div><div class="cell-sub mono">{entry.fingerprint.slice(0, 23)}…</div></td>
              <td class="mono small">{entry.names.join(", ")}</td><td><StatusBadge label={state.label} tone={state.tone} /><div class="cell-sub">{t("certificates.field.created_lower")} <TimeAgo value={entry.created_at} /></div></td>
              <td class="right"><button type="button" class="btn secondary small" onclick={() => download(certificateDownloadUrl(entry.id, "cert"))}>{t("terms.certificate")}</button><button type="button" class="btn secondary small" onclick={() => download(certificateDownloadUrl(entry.id, "key"))}>{t("terms.key")}</button><button type="button" class="btn danger small" onclick={() => (deleting = entry)}>{t("common.action.delete")}</button></td></tr>
          {/each}</tbody></table>
      </div>
    {/if}
  {/if}
</section>

{#if !loading}
<section class="section api-tls-section">
  <div class="section-head"><div><h2>{t("hostmap.title")}</h2><p class="section-description">{t("hostmap.subtitle")}</p></div></div>
  <SearchField bind:value={hostFilter} placeholder={t("hostmap.search")} count={t("common.count_of", { shown: visibleHosts.length, total: hosts.length })} />
  <div class="list-primary-action"><button type="button" class="btn primary" onclick={() => hosts.push({ hostname: "", address: "" })}>{t("hostmap.create")}</button></div>

  {#if hosts.length === 0}
    <EmptyState title={t("hostmap.empty")} description={t("hostmap.empty_hint")} />
  {:else}
    <div class="table-wrap"><table><thead><tr><th>{t("hostmap.field.hostname")}</th><th>{t("hostmap.field.target")}</th><th class="right"></th></tr></thead><tbody>
      {#each visibleHosts as item (item.index)}
        <tr><td><input class="table-input mono" type="text" bind:value={item.entry.hostname} placeholder={t("example.node_hostname")} /></td><td><input class="table-input mono" type="text" bind:value={item.entry.address} placeholder="203.0.113.10" /></td><td class="right"><button type="button" class="btn ghost small" onclick={() => hosts.splice(item.index, 1)}>{t("common.action.remove")}</button></td></tr>
      {/each}
    </tbody></table></div>
  {/if}
  {#if hostsDirty}<div class="inline-save-bar"><span class="muted small">{t("common.state.unsaved_changes")}</span><button type="button" class="btn secondary" onclick={() => { hosts = parseHosts(originalHosts); }}>{t("common.action.discard")}</button><button type="button" class="btn primary" disabled={busy} onclick={saveHosts}>{t("common.action.save")}</button></div>{/if}
</section>
{/if}

<CertificateModal bind:open={createOpen} {nodes} oncreated={() => void load()} />
<ConfirmDialog open={deleting !== null} title={deleting ? t("common.action.delete_named", { name: deleting.name }) : ""} danger {busy} confirmLabel={t("common.action.delete")} facts={[[t("common.state.will_be_deleted"), t("certificates.stored_in_zoneforge")],[t("common.state.unchanged"), t("certificates.proxy_unchanged")]]} onconfirm={remove} oncancel={() => (deleting = null)} />
