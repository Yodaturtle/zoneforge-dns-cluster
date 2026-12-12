<script lang="ts">
  import { LANGUAGES, t } from "$lib/i18n";
  import { api } from "$lib/api/client";
  import { auth } from "$lib/auth/auth.store.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";

  import PageHeader from "$lib/components/PageHeader.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import TimeAgo from "$lib/components/TimeAgo.svelte";
  import MailSettings from "./mail/MailSettings.svelte";
  import PrivacyReport from "./privacy/PrivacyReport.svelte";
  import SsoSettings from "./sso/SsoSettings.svelte";
  import Tabs from "$lib/components/Tabs.svelte";
  import { router } from "$lib/navigation/router.svelte";

  interface Props { tab?: string }
  let { tab = "general" }: Props = $props();

  const TABS = [
    { id: "general", label: t("settings.tab.general") },
    { id: "retention", label: t("settings.tab.retention") },
    { id: "sign-in", label: t("nav.sign_in") },
    { id: "mail", label: t("settings.tab.mail") },
    { id: "privacy", label: t("privacy.tab") },
  ];
  import MaintenanceSettings from "./MaintenanceSettings.svelte";

  interface Setting {
    key: string; label: string; description: string;
    kind: string; value: string; default: string; unit?: string;
  }



  interface Diagnostics {
    version: string; build_date: string; database: string; public_url: string;
    resolver: string; trusted_proxies: string[]; history: string;
    running_operations: number; last_checks: Record<string, string>;
  }

  const SIGN_IN = ["auth.passkey_prompt"];
  const GENERAL = ["instance.name", "ui.language", "dns.resolver", "ui.default_ttl", "network.private_targets"];
  const SOA_DEFAULTS = ["soa.ttl", "soa.refresh", "soa.retry", "soa.expire", "soa.negative_ttl"];
  const OPERATIONS = [
    "probe.node_interval", "health.node_failure_threshold", "probe.zone_interval",
    "registration.cache_hours",
  ];
  const RETENTION = [
    "retention.audit_days", "retention.login_days", "retention.operations_days", "retention.metrics_days",
    "retention.snapshot_days", "retention.registration_days", "retention.idempotency_days", "retention.mail_log_days",
  ];

  // A period of zero days keeps the entries permanently. The last period
  // entered comes back when "permanent" is switched off again.
  let lastPeriod: Record<string, string> = {};

  function setPermanent(setting: Setting, permanent: boolean) {
    if (permanent) {
      if (Number(setting.value) > 0) lastPeriod[setting.key] = setting.value;
      setting.value = "0";
    } else {
      setting.value = lastPeriod[setting.key] ?? (Number(setting.default) > 0 ? setting.default : "90");
    }
  }

  let settings = $state<Setting[]>([]);
  let environmentTargets = $state<string[]>([]);
  let original = $state<Record<string, string>>({});
  let diagnostics = $state<Diagnostics | null>(null);
  let loading = $state(true);
  let busy = $state(false);



  async function load() {
    loading = true;
    try {
      const result = await api.get<{ settings: Setting[]; environment?: { private_targets?: string[] } }>("/api/v1/settings");
      settings = result.settings ?? [];
      environmentTargets = result.environment?.private_targets ?? [];
      original = Object.fromEntries(settings.map((entry) => [entry.key, entry.value]));


      diagnostics = await api.get<Diagnostics>("/api/v1/diagnostics");
    } finally {
      loading = false;
    }
  }

  $effect(() => { void load(); });

  let dirty = $derived(settings.some((entry) => original[entry.key] !== entry.value));

  function group(keys: string[]): Setting[] {
    return settings.filter((entry) => keys.includes(entry.key));
  }

  function readableSeconds(raw: string): string {
    const seconds = Number(raw);
    if (!Number.isFinite(seconds) || seconds < 1) return "";
    if (seconds % 86400 === 0) {
      const days = seconds / 86400;
      return `${days} ${days === 1 ? t("common.unit.day") : t("common.unit.days")}`;
    }
    if (seconds % 3600 === 0) {
      const hours = seconds / 3600;
      return `${hours} ${hours === 1 ? t("common.unit.hour") : t("common.unit.hours")}`;
    }
    if (seconds % 60 === 0) {
      const minutes = seconds / 60;
      return t("common.unit.minutes_count", { minutes });
    }
    return t("common.unit.seconds_count", { seconds });
  }



  async function save() {
    busy = true;
    try {
      const payload: Record<string, string> = {};
      for (const entry of settings) {
        if (original[entry.key] !== entry.value) payload[entry.key] = String(entry.value);
      }


      const result = await api.put<{ note: string }>("/api/v1/settings", payload);
      toasts.ok(result.note || t("common.message.saved"));
      await Promise.all([load(), auth.load()]);
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("settings.error.save_failed"));
    } finally {
      busy = false;
    }
  }

  function reset() {
    settings = settings.map((entry) => ({ ...entry, value: original[entry.key] ?? entry.value }));
  }
</script>

<PageHeader title={t("nav.settings")} subtitle={t("settings.preferences.scope")}>
  {#snippet actions()}
    {#if tab === "general" || tab === "retention" || tab === "sign-in"}
      <button type="button" class="btn ghost" disabled={!dirty || busy} onclick={reset}>{t("common.action.discard")}</button>
      <button type="button" class="btn primary" disabled={!dirty || busy} onclick={save} data-testid="settings-save">
        {busy ? "…" : t("common.action.save")}
      </button>
    {/if}
  {/snippet}
</PageHeader>

<div class="page-body">
  <Tabs tabs={TABS} active={tab} onselect={(id) => router.go(`/settings/${id}`)} />

  {#if loading}
    <LoadingState what={t("nav.settings")} rows={5} />
  {:else if tab === "mail"}
    <MailSettings />
  {:else if tab === "retention"}
    <section class="section" data-testid="retention-settings">
      <div class="section-head"><div><h2>{t("settings.retention.title")}</h2><p class="section-description">{t("settings.retention.subtitle")}</p></div></div>
      <div class="card">
        {#each group(RETENTION) as setting (setting.key)}
          {@const permanent = Number(setting.value) === 0}
          <div class="setting-row" data-testid="retention-{setting.key}">
            <div>
              <div class="setting-label">{setting.label}</div>
              <div class="setting-desc">{setting.description}</div>
            </div>
            <div class="setting-control retention-control">
              {#if !permanent}
                <input type="number" bind:value={setting.value} min="1" max={setting.key === "retention.mail_log_days" ? "3650" : undefined} />
                {#if setting.unit}<span class="unit">{setting.unit}</span>{/if}
              {/if}
              <label class="checkbox">
                <input type="checkbox" checked={permanent} onchange={(event) => setPermanent(setting, event.currentTarget.checked)} />
                <span>{t("settings.retention.permanent")}</span>
              </label>
            </div>
          </div>
        {/each}
      </div>
    </section>
  {:else if tab === "privacy"}
    <PrivacyReport />
  {:else if tab === "sign-in"}
    <SsoSettings />

    <section class="section">
      <div class="section-head"><div><h2>{t("terms.passkeys")}</h2></div></div>
      <div class="card">
        {#each group(SIGN_IN) as setting (setting.key)}
          <div class="setting-row">
            <div>
              <div class="setting-label">{setting.label}</div>
              <div class="setting-desc">{setting.description}</div>
            </div>
            <div class="setting-control">
              <label class="checkbox setting-switch">
                <input type="checkbox" checked={setting.value === "true"}
                  onchange={(event) => (setting.value = event.currentTarget.checked ? "true" : "false")} />
                <span>{t("common.state.active")}</span>
              </label>
            </div>
          </div>
        {/each}
      </div>
    </section>
  {:else}
    {#if diagnostics}
      <section class="section">
        <div class="section-head"><h2>{t("settings.diagnostics.title")}</h2></div>

        <div class="diagnostics">
          <div class="card">
            <div class="chart-title">{t("settings.diagnostics.application")}</div>
            <dl class="detail-list">
              <div><dt>{t("common.field.version")}</dt><dd class="mono">{diagnostics.version}</dd></div>
              <div><dt>{t("settings.diagnostics.built_at")}</dt><dd class="mono">{diagnostics.build_date}</dd></div>
              <div><dt>{t("settings.diagnostics.database")}</dt><dd class="mono">{diagnostics.database}</dd></div>
            </dl>
          </div>

          <div class="card">
            <div class="chart-title">{t("settings.diagnostics.network")}</div>
            <dl class="detail-list">
              <div><dt>{t("settings.diagnostics.public_url")}</dt><dd class="mono">{diagnostics.public_url}</dd></div>
              <div><dt>{t("settings.diagnostics.resolver")}</dt><dd class="mono">{diagnostics.resolver}</dd></div>
              <div>
                <dt>{t("settings.diagnostics.trusted_proxies")}</dt>
                <dd class="mono">{diagnostics.trusted_proxies?.join(", ") || t("common.state.none_lower")}</dd>
              </div>
            </dl>
          </div>

          <div class="card">
            <div class="chart-title">{t("settings.diagnostics.background")}</div>
            <dl class="detail-list">
              <div><dt>{t("settings.diagnostics.running_operations")}</dt><dd>{diagnostics.running_operations}</dd></div>
              <div><dt>{t("settings.diagnostics.measurements")}</dt><dd>{diagnostics.history}</dd></div>
              {#each Object.entries(diagnostics.last_checks ?? {}) as [name, at] (name)}
                <div><dt>{t("settings.diagnostics.last_check", { name })}</dt><dd><TimeAgo value={at} /></dd></div>
              {/each}
            </dl>
          </div>
        </div>
      </section>
    {/if}

    <section class="section">
      <div class="section-head"><div><h2>{t("settings.dns.title")}</h2><p class="section-description">{t("settings.dns.subtitle")}</p></div></div>
      <div class="card">
        {#each group(GENERAL) as setting (setting.key)}
          <div class="setting-row">
            <div>
              <div class="setting-label">{setting.label}</div>
              <div class="setting-desc">{setting.description}</div>
            </div>
            <div class="setting-control">
              {#if setting.kind === "language"}
                <select bind:value={setting.value}>
                  {#each LANGUAGES as code (code)}
                    <option value={code}>{t(`language.name.${code}`)}</option>
                  {/each}
                </select>
              {:else if setting.kind === "targets"}
                <div class="targets-control">
                  <textarea rows="3" spellcheck="false" bind:value={setting.value} data-testid="private-targets"
                    placeholder={t("example.private_targets")}></textarea>
                  {#if environmentTargets.length}
                    <span class="setting-desc">{t("settings.private_targets.environment", { targets: environmentTargets.join(", ") })}</span>
                  {/if}
                </div>
              {:else}
                <input
                  type={setting.kind === "number" ? "number" : "text"}
                  bind:value={setting.value}
                  min={setting.key === "ui.default_ttl" ? "1" : "0"}
                />
                {#if setting.unit}<span class="unit">{setting.unit}</span>{/if}
              {/if}
            </div>
          </div>
        {/each}
      </div>
    </section>

    <section class="section">
      <div class="section-head">
        <div>
          <h2>{t("settings.dns.soa_defaults")}</h2>
          <p class="section-description">
            {t("settings.dns.soa_defaults_hint")}
          </p>
        </div>
      </div>
      <div class="card">
        {#each group(SOA_DEFAULTS) as setting (setting.key)}
          <div class="setting-row">
            <div>
              <div class="setting-label">{setting.label}</div>
              <div class="setting-desc">{setting.description}</div>
            </div>
            <div class="setting-control">
              <input type="number" bind:value={setting.value} min="1" />
              <span class="unit">{setting.unit ?? t("common.unit.seconds")}</span>
              <span class="setting-human">{readableSeconds(setting.value)}</span>
            </div>
          </div>
        {/each}
      </div>
    </section>

    <section class="section">
      <div class="section-head"><div><h2>{t("settings.monitoring.title")}</h2><p class="section-description">{t("settings.monitoring.subtitle")}</p></div></div>
      <div class="card">
        {#each group(OPERATIONS) as setting (setting.key)}
          <div class="setting-row">
            <div>
              <div class="setting-label">{setting.label}</div>
              <div class="setting-desc">{setting.description}</div>
            </div>
            <div class="setting-control">
              <input type="number" bind:value={setting.value} min={setting.key === "registration.cache_hours" || setting.key === "health.node_failure_threshold" ? "1" : "0"} max={setting.key === "health.node_failure_threshold" ? "100" : undefined} />
              {#if setting.unit}<span class="unit">{setting.unit}</span>{/if}
            </div>
          </div>
        {/each}
      </div>
    </section>

    <MaintenanceSettings />

  {/if}
</div>
