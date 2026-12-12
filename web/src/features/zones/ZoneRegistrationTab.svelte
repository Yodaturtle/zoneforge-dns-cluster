<script lang="ts">
  import { language, locale, t } from "$lib/i18n";
  import type { RegistrationContact, RegistrationData } from "$lib/api/types";
  import EmptyState from "$lib/components/EmptyState.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import StatusBadge from "$lib/components/StatusBadge.svelte";
  import { getRegistrationData } from "./zones.api";

  interface Props {
    zoneId: string;
    zoneName: string;
  }

  let { zoneId, zoneName }: Props = $props();
  let data = $state<RegistrationData | null>(null);
  let loading = $state(true);
  let error = $state("");

  const ROLE_LABELS: Record<string, string> = {
    registrant: t("registration.contact.holder"),
    registrar: t("registration.registrar"),
    administrative: t("nav.administration"),
    technical: t("registration.contact.tech"),
    abuse: t("registration.contact.abuse"),
    billing: t("registration.contact.billing"),
    reseller: t("registration.reseller"),
    sponsor: t("registration.sponsor"),
  };

  const EVENT_LABELS: Record<string, string> = {
    registration: t("registration.event.registration"),
    expiration: t("registration.event.expiration"),
    "last changed": t("registration.event.last_changed"),
    "last update of RDAP database": t("registration.event.rdap_update"),
    reregistration: t("registration.event.reregistration"),
    reinstantiation: t("registration.event.reactivation"),
    transfer: t("registration.event.transfer"),
    locked: t("registration.event.locked"),
    unlocked: t("registration.event.unlocked"),
  };

  function isDEDomain(value: string): boolean {
    return value.trim().toLowerCase().replace(/\.$/, "").endsWith(".de");
  }

  function registryExternalLookupURL(domain: string): string {
    const normalized = domain.trim().toLowerCase().replace(/\.$/, "");
    return `https://webwhois.denic.de/?lang=${language() === "de" ? "de" : "en"}&query=${encodeURIComponent(normalized)}`;
  }

  let isDEZone = $derived(isDEDomain(zoneName));
  let externalLookupURL = $derived(registryExternalLookupURL(zoneName));

  async function load(refresh = false) {
    loading = true;
    error = "";
    try {
      data = await getRegistrationData(zoneId, refresh);
    } catch (caught) {
      data = null;
      error = caught instanceof Error ? caught.message : t("registration.error.load_failed_long");
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void zoneId;
    void zoneName;
    if (isDEZone) {
      data = null;
      error = "";
      loading = false;
      return;
    }
    void load(false);
  });

  function roleLabel(role: string): string {
    return ROLE_LABELS[role.toLowerCase()] ?? role;
  }

  function roles(contact: RegistrationContact): string {
    return contact.roles.map(roleLabel).join(", ") || t("registration.field.contact");
  }

  function eventLabel(action: string): string {
    return EVENT_LABELS[action.toLowerCase()] ?? action;
  }

  function formatDate(value: string): string {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return value || "—";
    return date.toLocaleString(locale(), { dateStyle: "medium", timeStyle: "short" });
  }

  function contactTitle(contact: RegistrationContact): string {
    return contact.organization || contact.name || contact.handle || "—";
  }

</script>

<div class="registration-head">
  <div>
    <h2>{t("registration.public_data")}</h2>
    <p class="section-hint">
      {#if isDEZone}
        {t("registration.denic.not_queried_short")}
      {:else}
        {t("registration.explanation")}
      {/if}
    </p>
  </div>
  <div class="registration-actions">
    {#if isDEZone}
      <a class="btn ghost small" href={externalLookupURL} target="_blank" rel="noreferrer">{t("registration.denic_lookup")}</a>
    {:else}
      <button type="button" class="btn secondary small" disabled={loading} onclick={() => load(true)}>
        {loading ? "…" : t("registration.action.refresh")}
      </button>
    {/if}
  </div>
</div>

{#if isDEZone}
  <div class="message info">
    {t("registration.denic.no_queries")}
  </div>
{:else if loading}
  <LoadingState what={t("registration.data")} rows={4} />
{:else if error}
  <EmptyState title={t("registration.none")} description={error} />
{:else if data}
  {#if data.stale || data.lookup_warning}
    <div class="message info">
      {t("registration.cached_with_time", { warning: data.lookup_warning || t("registration.cached_notice"), time: formatDate(data.retrieved_at) })}
    </div>
  {/if}

  <div class="registration-grid">
    <section class="card registration-card">
      <div class="section-head"><h3>{t("registration.domain_registrar")}</h3></div>
      <dl class="detail-list compact-details">
        <div><dt>{t("registration.field.domain")}</dt><dd class="mono">{data.unicode_domain || data.domain || zoneName}</dd></div>
        {#if data.requested_domain && data.domain && data.requested_domain !== data.domain}
          <div><dt>{t("registration.field.queried_for")}</dt><dd class="mono">{data.requested_domain}</dd></div>
        {/if}
        <div>
          <dt>{t("registration.registrar")}</dt>
          <dd>
            {#if data.registrar}
              <strong>{contactTitle(data.registrar)}</strong>
              {#if data.registrar.registrar_id}<span class="cell-sub">{t("registration.iana_id", { id: data.registrar.registrar_id })}</span>{/if}
            {:else}
              <span class="muted">{t("registration.not_public")}</span>
            {/if}
          </dd>
        </div>
        {#if data.registrar?.email}<div><dt>{t("common.field.email")}</dt><dd><a href={`mailto:${data.registrar.email}`}>{data.registrar.email}</a></dd></div>{/if}
        {#if data.registrar?.phone}<div><dt>{t("common.field.phone")}</dt><dd>{data.registrar.phone}</dd></div>{/if}
        <div><dt>{t("registration.dnssec_registry")}</dt><dd>{data.dnssec ? t("registration.signed_delegation") : t("registration.not_signed")}</dd></div>
        <div>
          <dt>{t("common.field.source")}</dt>
          <dd><a href={data.source_url} target="_blank" rel="noreferrer">{t("registration.open_source")}</a></dd>
        </div>
        <div><dt>{t("registration.last_queried")}</dt><dd>{formatDate(data.retrieved_at)}</dd></div>
      </dl>
    </section>

    <section class="card registration-card">
      <div class="section-head"><h3>{t("registration.status_dates")}</h3></div>
      {#if data.status.length > 0}
        <div class="status-list">
          {#each data.status as status (status)}<StatusBadge label={status} tone="neutral" plain />{/each}
        </div>
      {:else}
        <p class="muted">{t("registration.no_status")}</p>
      {/if}
      {#if data.events.length > 0}
        <dl class="detail-list compact-details events">
          {#each data.events as event (`${event.action}:${event.date}`)}
            <div><dt>{eventLabel(event.action)}</dt><dd>{formatDate(event.date)}</dd></div>
          {/each}
        </dl>
      {/if}
    </section>
  </div>

  {#if data.requested_domain && data.domain && data.requested_domain !== data.domain}
    <div class="message info">
      {t("registration.parent_used", { zone: data.requested_domain, parent: data.domain })}
    </div>
  {/if}

  {#if data.redacted}
    <div class="message info">
      {t("registration.redacted")}
    </div>
  {/if}


  <section class="section">
    <div class="section-head"><h2>{t("registration.public_contacts")}</h2></div>
    {#if data.contacts.length === 0}
      <div class="message info">
        {t("registration.no_contacts_normal")}
      </div>
    {:else}
      <div class="table-wrap">
        <table>
          <thead><tr><th>{t("users.field.role")}</th><th>{t("registration.contact.name_or_org")}</th><th>{t("common.field.email")}</th><th>{t("common.field.phone")}</th><th>{t("common.field.address")}</th></tr></thead>
          <tbody>
            {#each data.contacts as contact, index (`${contact.handle ?? "contact"}:${index}`)}
              <tr>
                <td>{roles(contact)}</td>
                <td>
                  <div class="cell-primary">{contactTitle(contact)}</div>
                  {#if contact.name && contact.organization}<div class="cell-sub">{contact.name}</div>{/if}
                  {#if contact.handle}<div class="cell-sub mono">{contact.handle}</div>{/if}
                </td>
                <td>{#if contact.email}<a href={`mailto:${contact.email}`}>{contact.email}</a>{:else}<span class="muted">—</span>{/if}</td>
                <td>{contact.phone || "—"}</td>
                <td>{contact.address || "—"}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </section>

  <section class="section registration-grid">
    <div class="card registration-card">
      <div class="section-head"><h3>{t("registration.nameservers_registry")}</h3></div>
      {#if data.nameservers.length > 0}
        <div class="mono nameserver-list">{#each data.nameservers as nameserver (nameserver)}<div>{nameserver}</div>{/each}</div>
      {:else}<p class="muted">{t("registration.no_nameservers")}</p>{/if}
    </div>

    <div class="card registration-card">
      <div class="section-head"><h3>{t("registration.notices")}</h3></div>
      {#if data.notices.length > 0}
        <ul class="notice-list">{#each data.notices as notice, index (`${index}:${notice}`)}<li>{notice}</li>{/each}</ul>
      {:else}<p class="muted">{t("registration.no_notices")}</p>{/if}
    </div>
  </section>
{/if}

<style>
  .registration-head { display: flex; align-items: flex-start; gap: 1rem; justify-content: space-between; }
  .registration-head h2 { margin: 0 0 .25rem; }
  .registration-head .section-hint { margin: 0; max-width: 72rem; }
  .registration-actions { display: flex; align-items: center; gap: .45rem; flex-wrap: wrap; }
  .registration-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 1rem; }
  .registration-card { min-width: 0; }
  .compact-details > div { grid-template-columns: 10rem minmax(0, 1fr); }
  .compact-details dd { min-width: 0; overflow-wrap: anywhere; }
  .status-list { display: flex; flex-wrap: wrap; gap: .45rem; margin-bottom: .75rem; }
  .events { margin-top: .35rem; }
  .nameserver-list { display: grid; gap: .35rem; }
  .notice-list { margin: 0; padding-left: 1.2rem; display: grid; gap: .5rem; }
  @media (max-width: 850px) {
    .registration-grid { grid-template-columns: 1fr; }
    .registration-head { flex-direction: column; }
  }
</style>
