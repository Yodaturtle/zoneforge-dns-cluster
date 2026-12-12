<script lang="ts">
  import { t, locale, language } from "$lib/i18n";
  import type { RegistrationContact, RegistrationData } from "$lib/api/types";
  import { router } from "$lib/navigation/router.svelte";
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

  function isDEDomain(value: string): boolean {
    return value.trim().toLowerCase().replace(/\.$/, "").endsWith(".de");
  }

  function denicLookupURL(value: string): string {
    const normalized = value.trim().toLowerCase().replace(/\.$/, "");
    return `https://webwhois.denic.de/?lang=${language() === "de" ? "de" : "en"}&query=${encodeURIComponent(normalized)}`;
  }

  let isDEZone = $derived(isDEDomain(zoneName));
  let externalLookupURL = $derived(denicLookupURL(zoneName));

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

  async function load(refresh: boolean) {
    loading = true;
    error = "";
    try {
      data = await getRegistrationData(zoneId, refresh);
    } catch (caught) {
      data = null;
      error = caught instanceof Error ? caught.message : t("registration.error.load_failed");
    } finally {
      loading = false;
    }
  }

  function registrarTitle(contact?: RegistrationContact): string {
    if (!contact) return "—";
    return contact.organization || contact.name || contact.handle || "—";
  }

  function formatDate(value?: string): string {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return value;
    return date.toLocaleDateString(locale(), { dateStyle: "medium" });
  }

  function eventDate(registration: RegistrationData, actions: string[]): string {
    const normalizedActions = actions.map((action) => action.toLowerCase());
    const event = registration.events.find((entry) => normalizedActions.includes(entry.action.toLowerCase()));
    return formatDate(event?.date);
  }

  function registrationDate(registration: RegistrationData): string {
    return eventDate(registration, ["registration", "reregistration"]);
  }

  function expirationDate(registration: RegistrationData): string {
    return eventDate(registration, ["expiration", "expiry", "expires"]);
  }

  function roleLabel(role: string): string {
    return ROLE_LABELS[role.toLowerCase()] ?? role;
  }

  function contactRoles(contact: RegistrationContact): string {
    return contact.roles.map(roleLabel).join(", ") || "—";
  }

  function contactName(contact: RegistrationContact): string {
    if (contact.name && contact.organization && contact.name !== contact.organization) {
      return `${contact.name} · ${contact.organization}`;
    }
    return contact.name || contact.organization || contact.handle || "—";
  }

  let visibleContacts = $derived(data?.contacts.slice(0, 2) ?? []);
</script>

<section class="registration-summary" aria-label={t("registration.summary_for", { zone: zoneName })}>
  <div class="registration-summary-head">
    <div>
      <div class="registration-summary-title">{t("registration.title")}</div>
      {#if data?.requested_domain && data.domain && data.requested_domain !== data.domain}
        <div class="registration-summary-subtitle">
          {t("registration.parent_domain")} <span class="mono">{data.domain}</span>
        </div>
      {/if}
    </div>
    <div class="registration-summary-actions">
      {#if isDEZone}
        <a class="btn ghost small" href={externalLookupURL} target="_blank" rel="noreferrer">{t("registration.denic_lookup")}</a>
      {:else}
        <button type="button" class="btn secondary small" disabled={loading} onclick={() => void load(true)}>
          {loading ? "…" : t("common.action.refresh")}
        </button>
      {/if}
      <button type="button" class="btn ghost small" onclick={() => router.go(`/zones/${zoneId}/registration`)}>
        {t("registration.more_info")}
      </button>
    </div>
  </div>

  {#if isDEZone}
    <div class="registration-summary-state">
      {t("registration.denic.not_queried")}
    </div>
  {:else if loading && !data}
    <div class="registration-summary-state">{t("registration.loading")}</div>
  {:else if error}
    <div class="registration-summary-state error-text">{error}</div>
  {:else if data}
    {#if data.stale || data.lookup_warning}
      <div class="registration-cache-warning">
        {data.lookup_warning || t("registration.cached_notice")}
      </div>
    {/if}

    <dl class="registration-facts">
      <div class="registration-fact">
        <dt>{t("registration.registered_at")}</dt>
        <dd>{registrarTitle(data.registrar)}</dd>
      </div>
      <div class="registration-fact">
        <dt>{t("registration.registered_since")}</dt>
        <dd>{registrationDate(data)}</dd>
      </div>
      <div class="registration-fact">
        <dt>{t("certificates.field.expires")}</dt>
        <dd>{expirationDate(data)}</dd>
      </div>
    </dl>

    <div class="registration-contacts">
      <div class="registration-contacts-title">{t("registration.public_contacts")}</div>
      {#if visibleContacts.length === 0}
        <div class="registration-contact-empty">{t("registration.no_public_contacts")}</div>
      {:else}
        {#each visibleContacts as contact, index (`${contact.handle ?? "contact"}:${index}`)}
          <section class="registration-contact" aria-label={t("registration.public_contact_numbered", { number: index + 1 })}>
            <div class="registration-contact-title">{t("registration.contact_numbered", { number: index + 1 })}</div>
            <dl class="registration-contact-facts">
              <div><dt>{t("users.field.role")}</dt><dd>{contactRoles(contact)}</dd></div>
              <div><dt>{t("registration.contact.name_or_org")}</dt><dd>{contactName(contact)}</dd></div>
              <div><dt>{t("common.field.email")}</dt><dd>{#if contact.email}<a href={`mailto:${contact.email}`}>{contact.email}</a>{:else}—{/if}</dd></div>
              <div><dt>{t("common.field.phone")}</dt><dd>{contact.phone || "—"}</dd></div>
              <div><dt>{t("common.field.address")}</dt><dd>{contact.address || "—"}</dd></div>
            </dl>
          </section>
        {/each}
        {#if data.contacts.length > 2}
          <div class="registration-contact-more">
            {t("registration.more_contacts", { count: data.contacts.length - 2 })}
          </div>
        {/if}
      {/if}
    </div>
  {/if}
</section>

<style>
  .registration-summary {
    min-width: 0;
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    background: var(--surface);
    overflow: hidden;
  }

  .registration-summary-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: .75rem;
    padding: .7rem .85rem .6rem;
  }

  .registration-summary-title {
    color: var(--text-muted);
    font-size: 11.5px;
    font-weight: 650;
    text-transform: uppercase;
    letter-spacing: .04em;
  }

  .registration-summary-subtitle {
    margin-top: .15rem;
    color: var(--text-muted);
    font-size: 11.5px;
  }

  .registration-summary-actions {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: .35rem;
    flex-wrap: wrap;
  }

  .registration-summary-state {
    border-top: 1px solid var(--border);
    padding: .75rem .85rem;
    color: var(--text-muted);
    font-size: 12px;
  }

  .error-text { color: var(--critical); }

  .registration-cache-warning {
    border-top: 1px solid var(--border);
    padding: .6rem .85rem;
    color: var(--text-muted);
    font-size: 11.5px;
    line-height: 1.45;
  }

  .registration-facts,
  .registration-contact-facts {
    margin: 0;
  }

  .registration-fact,
  .registration-contact-facts > div {
    display: grid;
    grid-template-columns: minmax(145px, .75fr) minmax(0, 1.25fr);
    gap: .8rem;
    align-items: start;
    min-width: 0;
    padding: .55rem .85rem;
    border-top: 1px solid var(--border);
  }

  .registration-fact dt,
  .registration-contact-facts dt {
    color: var(--text-muted);
    font-size: 11.5px;
  }

  .registration-fact dd,
  .registration-contact-facts dd {
    min-width: 0;
    margin: 0;
    overflow-wrap: anywhere;
    font-size: 13px;
    font-weight: 600;
  }

  .registration-contacts {
    border-top: 1px solid var(--border);
  }

  .registration-contacts-title,
  .registration-contact-title {
    padding: .55rem .85rem .4rem;
    color: var(--text-muted);
    font-size: 11.5px;
    font-weight: 650;
    text-transform: uppercase;
    letter-spacing: .035em;
  }

  .registration-contact + .registration-contact {
    border-top: 1px solid var(--border);
  }

  .registration-contact-facts > div:first-child {
    border-top: 0;
  }

  .registration-contact-empty,
  .registration-contact-more {
    padding: .55rem .85rem .7rem;
    color: var(--text-muted);
    font-size: 11.5px;
  }

  .registration-contact-more {
    border-top: 1px solid var(--border);
  }

  @media (max-width: 520px) {
    .registration-summary-head { flex-direction: column; }
    .registration-summary-actions { justify-content: flex-start; }
    .registration-fact,
    .registration-contact-facts > div {
      grid-template-columns: 1fr;
      gap: .18rem;
    }
  }
</style>
