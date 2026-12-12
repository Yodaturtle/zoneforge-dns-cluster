<script lang="ts">
  import { t, locale } from "$lib/i18n";
  import { api } from "$lib/api/client";
  import { toasts } from "$lib/stores/toasts.store.svelte";

  interface Setting {
    key: string;
    value: string;
  }

  interface MaintenanceWindow {
    id: string;
    name: string;
    days: number[];
    start: string;
    duration_minutes: number;
    enabled: boolean;
  }

  interface MaintenanceStatus {
    active: boolean;
    source?: "manual" | "scheduled";
    name?: string;
    until?: string;
  }

  const DAYS = [
    { value: 1, label: t("common.weekday_short.mon") },
    { value: 2, label: t("common.weekday_short.tue") },
    { value: 3, label: t("common.weekday_short.wed") },
    { value: 4, label: t("common.weekday_short.thu") },
    { value: 5, label: t("common.weekday_short.fri") },
    { value: 6, label: t("common.weekday_short.sat") },
    { value: 0, label: t("common.weekday_short.sun") },
  ];

  let loading = $state(true);
  let busy = $state(false);
  let status = $state<MaintenanceStatus>({ active: false });
  let timezone = $state(t("example.timezone"));
  let originalTimezone = $state(t("example.timezone"));
  let windows = $state<MaintenanceWindow[]>([]);
  let originalWindows = $state("[]");
  let manualHours = $state(2);

  let windowsJSON = $derived(JSON.stringify(windows));
  let dirty = $derived(timezone !== originalTimezone || windowsJSON !== originalWindows);

  function settingValue(settings: Setting[], key: string, fallback = ""): string {
    return settings.find((entry) => entry.key === key)?.value ?? fallback;
  }

  function parseWindows(raw: string): MaintenanceWindow[] {
    try {
      const parsed = JSON.parse(raw) as MaintenanceWindow[];
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  async function load() {
    loading = true;
    try {
      const [settingsResult, statusResult] = await Promise.all([
        api.get<{ settings: Setting[] }>("/api/v1/settings"),
        api.get<MaintenanceStatus>("/api/v1/maintenance/status"),
      ]);
      const rawWindows = settingValue(settingsResult.settings ?? [], "maintenance.windows", "[]");
      timezone = settingValue(settingsResult.settings ?? [], "maintenance.timezone", "UTC");
      originalTimezone = timezone;
      windows = parseWindows(rawWindows);
      originalWindows = JSON.stringify(windows);
      status = statusResult;
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("maintenance.error.load_failed"));
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void load();
    const timer = window.setInterval(() => {
      void api.get<MaintenanceStatus>("/api/v1/maintenance/status").then((current) => { status = current; }).catch(() => undefined);
    }, 30_000);
    return () => window.clearInterval(timer);
  });

  function newID(): string {
    return globalThis.crypto?.randomUUID?.() ?? `maintenance-${Date.now()}`;
  }

  function addWindow() {
    windows = [
      ...windows,
      {
        id: newID(),
        name: t("maintenance.example_name"),
        days: [0, 1, 2, 3, 4, 5, 6],
        start: "03:00",
        duration_minutes: 60,
        enabled: true,
      },
    ];
  }

  function patchWindow(id: string, patch: Partial<MaintenanceWindow>) {
    windows = windows.map((window) => window.id === id ? { ...window, ...patch } : window);
  }

  function removeWindow(id: string) {
    windows = windows.filter((window) => window.id !== id);
  }

  function toggleDay(id: string, day: number) {
    windows = windows.map((window) => {
      if (window.id !== id) return window;
      const days = window.days.includes(day)
        ? window.days.filter((entry) => entry !== day)
        : [...window.days, day];
      return { ...window, days };
    });
  }

  async function saveSchedule() {
    const invalid = windows.find((window) => !window.name.trim() || window.days.length === 0 || !window.start || window.duration_minutes < 1);
    if (invalid) {
      toasts.error(t("maintenance.error.incomplete"));
      return;
    }

    busy = true;
    try {
      const payload = {
        "maintenance.timezone": timezone,
        "maintenance.windows": JSON.stringify(windows),
      };
      const result = await api.put<{ note: string }>("/api/v1/settings", payload);
      toasts.ok(result.note || t("maintenance.message.saved"));
      originalTimezone = timezone;
      originalWindows = JSON.stringify(windows);
      status = await api.get<MaintenanceStatus>("/api/v1/maintenance/status");
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("maintenance.error.save_failed"));
    } finally {
      busy = false;
    }
  }

  async function startManual(hours: number) {
    if (!Number.isFinite(hours) || hours <= 0 || hours > 168) {
      toasts.error(t("maintenance.adhoc.range_error"));
      return;
    }

    busy = true;
    try {
      const until = new Date(Date.now() + hours * 60 * 60 * 1000).toISOString();
      await api.put("/api/v1/settings", { "maintenance.manual_until": until });
      status = await api.get<MaintenanceStatus>("/api/v1/maintenance/status");
      toasts.ok(t("maintenance.adhoc.started", { count: hours }));
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("maintenance.adhoc.start_failed"));
    } finally {
      busy = false;
    }
  }

  async function stopManual() {
    busy = true;
    try {
      await api.put("/api/v1/settings", { "maintenance.manual_until": "" });
      status = await api.get<MaintenanceStatus>("/api/v1/maintenance/status");
      toasts.ok(t("maintenance.adhoc.ended"));
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("maintenance.adhoc.end_failed"));
    } finally {
      busy = false;
    }
  }

  function formatUntil(value?: string): string {
    if (!value) return "";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return value;
    try {
      return new Intl.DateTimeFormat(locale(), {
        dateStyle: "short",
        timeStyle: "short",
        timeZone: timezone,
      }).format(date);
    } catch {
      return new Intl.DateTimeFormat(locale(), { dateStyle: "short", timeStyle: "short" }).format(date);
    }
  }
</script>

<section class="section">
  <div class="section-head">
    <div>
      <h2>{t("maintenance.title")}</h2>
      <p class="section-description">
        {t("maintenance.subtitle")}
      </p>
    </div>
  </div>

  {#if loading}
    <div class="card maintenance-loading">{t("maintenance.loading")}</div>
  {:else}
    <div class="maintenance-grid">
      <div class="card maintenance-card">
        <div class="maintenance-card-head">
          <div>
            <div class="chart-title">{t("maintenance.adhoc.title")}</div>
            <div class="setting-desc">{t("maintenance.adhoc.subtitle")}</div>
          </div>
          <span class:warn={status.active} class:ok={!status.active} class="badge">
            {status.active ? t("maintenance.state.active") : t("maintenance.state.normal")}
          </span>
        </div>

        {#if status.active}
          <div class="active-maintenance">
            <strong>{status.name || t("maintenance.state.maintenance")}</strong>
            {#if status.until}<span>{t("maintenance.until", { time: formatUntil(status.until) })}</span>{/if}
            {#if status.source === "scheduled"}<span class="muted small">{t("maintenance.state.scheduled")}</span>{/if}
          </div>
        {/if}

        <div class="quick-hours">
          {#each [1, 2, 4, 8] as hours}
            <button type="button" class="btn secondary small" disabled={busy} onclick={() => void startManual(hours)}>{t("common.unit.hours_short", { hours })}</button>
          {/each}
          <div class="custom-hours">
            <input type="number" min="1" max="168" bind:value={manualHours} aria-label={t("maintenance.adhoc.hours_label")} />
            <span>{t("common.unit.hours")}</span>
            <button type="button" class="btn primary small" disabled={busy} onclick={() => void startManual(manualHours)}>{t("common.action.start")}</button>
          </div>
        </div>

        {#if status.source === "manual"}
          <button type="button" class="btn danger small" disabled={busy} onclick={() => void stopManual()}>{t("maintenance.adhoc.end")}</button>
        {/if}
      </div>

      <div class="card maintenance-card">
        <div class="chart-title">{t("maintenance.evaluation.title")}</div>
        <div class="setting-desc">{t("maintenance.evaluation.hint")}</div>
        <div class="timezone-row">
          <label for="maintenance-timezone">{t("common.field.time_zone")}</label>
          <input id="maintenance-timezone" type="text" bind:value={timezone} placeholder={t("example.timezone")} />
        </div>
      </div>
    </div>

    <div class="card schedule-card">
      <div class="schedule-head">
        <div>
          <div class="chart-title">{t("maintenance.windows.title")}</div>
          <div class="setting-desc">{t("maintenance.windows.subtitle")}</div>
        </div>
        <button type="button" class="btn secondary small" onclick={addWindow}>{t("maintenance.windows.add")}</button>
      </div>

      {#if windows.length === 0}
        <div class="empty-schedule">{t("maintenance.windows.empty")}</div>
      {:else}
        <div class="window-list">
          {#each windows as window (window.id)}
            <div class="window-row">
              <div class="window-main">
                <input class="window-name" type="text" value={window.name} oninput={(event) => patchWindow(window.id, { name: event.currentTarget.value })} aria-label={t("maintenance.windows.name_label")} />
                <label class="checkbox enabled-toggle">
                  <input type="checkbox" checked={window.enabled} onchange={(event) => patchWindow(window.id, { enabled: event.currentTarget.checked })} />
                  {t("common.state.active")}
                </label>
              </div>

              <div class="weekday-row" aria-label={t("maintenance.windows.weekdays")}>
                {#each DAYS as day}
                  <button
                    type="button"
                    class:active={window.days.includes(day.value)}
                    class="day-button"
                    onclick={() => toggleDay(window.id, day.value)}
                  >{day.label}</button>
                {/each}
              </div>

              <div class="window-timing">
                <label>
                  <span>{t("common.field.start_short")}</span>
                  <input type="time" value={window.start} oninput={(event) => patchWindow(window.id, { start: event.currentTarget.value })} />
                </label>
                <label>
                  <span>{t("common.field.duration")}</span>
                  <div class="duration-input">
                    <input type="number" min="1" max="10080" value={window.duration_minutes} oninput={(event) => patchWindow(window.id, { duration_minutes: Number(event.currentTarget.value) })} />
                    <span>{t("common.unit.minutes")}</span>
                  </div>
                </label>
                <button type="button" class="btn danger small remove-button" onclick={() => removeWindow(window.id)}>{t("common.action.remove")}</button>
              </div>
            </div>
          {/each}
        </div>
      {/if}

      <div class="schedule-actions">
        <span class="muted small">{t("maintenance.windows.effect_hint")}</span>
        <button type="button" class="btn primary" disabled={!dirty || busy} onclick={() => void saveSchedule()}>{busy ? "…" : t("maintenance.windows.save")}</button>
      </div>
    </div>
  {/if}
</section>

<style>
  .maintenance-loading { color: var(--text-muted); }
  .maintenance-grid { display: grid; grid-template-columns: minmax(0, 1.5fr) minmax(260px, .8fr); gap: var(--gap); }
  .maintenance-card { min-width: 0; }
  .maintenance-card-head, .schedule-head, .schedule-actions, .window-main, .window-timing, .timezone-row, .custom-hours {
    display: flex;
    align-items: center;
    gap: .65rem;
  }
  .maintenance-card-head, .schedule-head { justify-content: space-between; }
  .active-maintenance {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: .5rem;
    margin-top: .8rem;
    padding: .6rem .75rem;
    border-radius: var(--radius);
    background: var(--surface-raised);
    font-size: 13px;
  }
  .quick-hours { display: flex; flex-wrap: wrap; gap: .45rem; align-items: center; margin-top: .9rem; }
  .custom-hours { margin-left: .2rem; color: var(--text-muted); font-size: 12.5px; }
  .custom-hours input { width: 78px; }
  .timezone-row { margin-top: .9rem; }
  .timezone-row label { font-size: 12.5px; color: var(--text-muted); }
  .timezone-row input { min-width: 180px; flex: 1; }
  .schedule-card { margin-top: var(--gap); }
  .window-list { margin-top: .75rem; }
  .window-row { padding: .9rem 0; border-top: 1px solid var(--border); }
  .window-main { justify-content: space-between; }
  .window-name { max-width: 360px; font-weight: 550; }
  .enabled-toggle { margin: 0; }
  .weekday-row { display: flex; flex-wrap: wrap; gap: .35rem; margin-top: .65rem; }
  .day-button {
    border: 1px solid var(--border-strong);
    background: var(--surface-raised);
    color: var(--text-muted);
    border-radius: var(--radius);
    min-width: 34px;
    padding: .28rem .45rem;
    font: inherit;
    font-size: 12px;
    cursor: pointer;
  }
  .day-button.active { border-color: var(--accent); color: var(--accent); background: color-mix(in srgb, var(--accent) 10%, var(--surface)); }
  .window-timing { margin-top: .65rem; flex-wrap: wrap; }
  .window-timing label { display: flex; align-items: center; gap: .45rem; color: var(--text-muted); font-size: 12.5px; }
  .window-timing input[type="time"] { width: 120px; }
  .duration-input { display: flex; align-items: center; gap: .4rem; }
  .duration-input input { width: 100px; }
  .remove-button { margin-left: auto; }
  .empty-schedule { padding: 1.1rem 0 .3rem; color: var(--text-muted); font-size: 13px; }
  .schedule-actions { justify-content: flex-end; flex-wrap: wrap; border-top: 1px solid var(--border); padding-top: .85rem; margin-top: .7rem; }
  .schedule-actions > span { margin-right: auto; }

  @media (max-width: 860px) {
    .maintenance-grid { grid-template-columns: 1fr; }
    .maintenance-card-head, .schedule-head, .window-main, .window-timing, .timezone-row { align-items: flex-start; }
    .schedule-head, .window-main { flex-direction: column; }
    .window-name { max-width: none; width: 100%; }
    .remove-button { margin-left: 0; }
  }
</style>
