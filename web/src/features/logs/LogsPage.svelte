<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { toneRank } from "$lib/table/sort";
  import { t } from "$lib/i18n";
  import { api } from "$lib/api/client";
  import type { Operation } from "$lib/api/types";
  import { router } from "$lib/navigation/router.svelte";
  import { auth } from "$lib/auth/auth.store.svelte";

  import PageHeader from "$lib/components/PageHeader.svelte";
  import SearchField from "$lib/components/SearchField.svelte";
  import Tabs from "$lib/components/Tabs.svelte";
  import StatusBadge from "$lib/components/StatusBadge.svelte";
  import TimeAgo from "$lib/components/TimeAgo.svelte";
  import EmptyState from "$lib/components/EmptyState.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import { operationStatus } from "$lib/formatting/status";
  import type { StatusView } from "$lib/formatting/status";
  import { clockTime } from "$lib/formatting/date";

  interface Props {
    tab: string;
  }

  let { tab }: Props = $props();

  interface AuditEvent {
    id: string;
    occurred_at: string;
    actor_name: string;
    action: string;
    object_label: string;
    result: string;
    message: string;
  }

  interface UnifiedEvent {
    key: string;
    source: "operation" | "audit";
    occurred_at: string;
    actor_name: string;
    action: string;
    object_label: string;
    result: string;
    message: string;
    operation?: Operation;
  }

  interface LogRecord {
    time: string;
    level: string;
    message: string;
    attrs?: Record<string, string>;
  }

  interface LoginEvent {
    occurred_at: string;
    username: string;
    result: string;
    reason: string;
    client_ip: string;
    user_agent: string;
  }

  let operations = $state<Operation[]>([]);
  let auditEvents = $state<AuditEvent[]>([]);
  let logRecords = $state<LogRecord[]>([]);
  let logins = $state<LoginEvent[]>([]);
  let openLog = $state<LogRecord | null>(null);
  let loginFilter = $state<"all" | "failed">("all");
  let loginQuery = $state("");
  let listFilter = $state("");


  const LOGIN_REASONS: Record<string, string> = {
    "": "logs.sign_ins.reason.password",
    "passkey": "logs.sign_ins.reason.passkey",
    "recovery code used": "logs.sign_ins.reason.recovery_code",
    "single sign-on": "logs.sign_ins.reason.sso",
    "second factor requested": "logs.sign_ins.reason.second_factor_requested",
    "wrong second factor": "logs.sign_ins.reason.wrong_second_factor",
    "wrong password": "logs.sign_ins.reason.wrong_password",
    "unknown user": "logs.sign_ins.reason.unknown_user",
    "locked out": "logs.sign_ins.reason.locked_out",
    "account disabled": "logs.sign_ins.reason.account_disabled",
    "local login not permitted for this account": "logs.sign_ins.reason.local_not_permitted",
  };

  function loginStatus(result: string): StatusView {
    if (result === "success") return { label: t("common.state.successful"), tone: "ok" };
    if (result === "challenge") return { label: t("logs.sign_ins.result.challenge"), tone: "neutral" };
    return { label: t("common.state.failed"), tone: "warn" };
  }

  function loginReason(event: LoginEvent): string {
    const key = LOGIN_REASONS[event.reason ?? ""];
    return key ? t(key) : (event.reason || "—");
  }

  function auditStatus(result: string): StatusView {
    return result === "success"
      ? { label: t("common.state.successful"), tone: "ok" }
      : { label: t("common.state.failed"), tone: "critical" };
  }

  function contains(...fields: (string | undefined)[]): boolean {
    const needle = listFilter.trim().toLowerCase();
    if (!needle) return true;
    return fields.some((field) => (field ?? "").toLowerCase().includes(needle));
  }

  let effectiveTab = $derived(tab === "activities" || tab === "audit" ? "events" : tab);

  let unifiedEvents = $derived.by(() => {
    const operationEvents: UnifiedEvent[] = operations.map((operation) => ({
      key: `operation:${operation.id}`,
      source: "operation",
      occurred_at: operation.started_at,
      actor_name: operation.actor_name,
      action: operation.type,
      object_label: operation.object_label,
      result: operation.status,
      message: operation.message,
      operation,
    }));
    const auditEntries: UnifiedEvent[] = auditEvents.map((event) => ({
      key: `audit:${event.id}`,
      source: "audit",
      occurred_at: event.occurred_at,
      actor_name: event.actor_name,
      action: event.action,
      object_label: event.object_label,
      result: event.result,
      message: event.message,
    }));
    return [...operationEvents, ...auditEntries]
      .sort((a, b) => b.occurred_at.localeCompare(a.occurred_at));
  });

  const eventSort = new TableSort<UnifiedEvent>({
    time: (event) => event.occurred_at,
    action: (event) => event.action,
    object: (event) => event.object_label,
    actor: (event) => event.actor_name || t("common.field.system"),
    result: (event) => toneRank(event.operation ? operationStatus(event.operation.status).tone : auditStatus(event.result).tone),
    source: (event) => event.source,
  }, "time", ["time"]);
  const loginSort = new TableSort<LoginEvent>({
    time: (event) => event.occurred_at,
    account: (event) => event.username,
    result: (event) => toneRank(loginStatus(event.result).tone),
    reason: (event) => loginReason(event),
    ip: (event) => event.client_ip,
    client: (event) => client(event.user_agent),
  }, "time", ["time"]);
  const logSort = new TableSort<LogRecord>({
    time: (record) => record.time,
    level: (record) => levelRank(record.level),
    message: (record) => record.message,
  });

  function levelRank(level: string): number {
    return { error: 0, warn: 1, info: 2, debug: 3 }[level.toLowerCase()] ?? 2;
  }

  let visibleEvents = $derived(eventSort.apply(
    unifiedEvents.filter((event) => contains(
      event.action, event.object_label, event.actor_name, event.message, event.result, event.source))));
  let sortedLogRecords = $derived(logSort.apply(logRecords));
  let expanded = $state<string | null>(null);
  let loading = $state(true);
  let level = $state("info");
  let filter = $state("");

  async function load() {
    loading = true;
    try {
      if (effectiveTab === "events") {
        const [operationResult, auditResult] = await Promise.all([
          api.get<{ operations: Operation[] }>("/api/v1/operations"),
          api.get<{ events: AuditEvent[] }>("/api/v1/audit?limit=500"),
        ]);
        operations = operationResult.operations ?? [];
        auditEvents = auditResult.events ?? [];
      } else if (effectiveTab === "logins") {
        const result = await api.get<{ events: LoginEvent[] }>("/api/v1/login-events?limit=200");
        logins = result.events ?? [];
      } else {
        const params = new URLSearchParams({ limit: "400", level, q: filter.trim() });
        const result = await api.get<{ records: LogRecord[] }>(`/api/v1/logs?${params}`);
        logRecords = result.records ?? [];
      }
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void effectiveTab;
    void load();
  });

  async function toggle(operation: Operation) {
    if (expanded === operation.id) {
      expanded = null;
      return;
    }

    const result = await api.get<{ operation: Operation }>(`/api/v1/operations/${operation.id}`);
    operations = operations.map((entry) => (entry.id === operation.id ? result.operation : entry));
    expanded = operation.id;
  }

  let tabs = $derived([
    { id: "events", label: t("logs.tab.events") },
    ...(auth.isAdmin ? [
      { id: "logins", label: t("logs.tab.sign_ins") },
      { id: "runtime", label: t("logs.tab.system") },
    ] : []),
  ]);

  let visibleLogins = $derived.by(() => {
    const needle = loginQuery.trim().toLowerCase();
    return loginSort.apply(logins.filter((event) => {
      if (loginFilter === "failed" && event.result !== "failure") return false;
      if (!needle) return true;
      return [event.username, loginStatus(event.result).label, loginReason(event), event.client_ip, event.user_agent]
        .some((value) => (value ?? "").toLowerCase().includes(needle));
    }));
  });

  /** Shorten the user agent to the part that is useful in the table. */
  function client(userAgent: string): string {
    if (!userAgent) return "—";
    const match = userAgent.match(/(Firefox|Chrome|Safari|Edg|curl)\/?([\d.]+)?/);
    return match ? `${match[1]}${match[2] ? " " + match[2].split(".")[0] : ""}` : userAgent.slice(0, 24);
  }
</script>

<PageHeader title={t("nav.logs")} />

<div class="page-body">
  <Tabs {tabs} active={tab} onselect={(id) => router.go(`/logs/${id}`)} />

  {#if loading}
    <LoadingState what={t("common.field.entries")} rows={5} />

  {:else if effectiveTab === "events"}
    <SearchField bind:value={listFilter} placeholder={t("logs.events.search")}
               count={t("common.count_of", { shown: visibleEvents.length, total: unifiedEvents.length })} />

    {#if unifiedEvents.length === 0}
      <EmptyState title={t("logs.events.empty")} />
    {:else}
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <SortHeader sort={eventSort} key="time" label={t("common.field.time")} />
              <SortHeader sort={eventSort} key="action" label={t("logs.field.event")} />
              <SortHeader sort={eventSort} key="object" label={t("audit.field.object")} />
              <SortHeader sort={eventSort} key="actor" label={t("audit.field.who")} />
              <SortHeader sort={eventSort} key="result" label={t("common.field.result")} />
              <SortHeader sort={eventSort} key="source" label={t("common.field.source")} />
              <th class="right"></th>
            </tr>
          </thead>
          <tbody>
            {#each visibleEvents as event (event.key)}
              {@const operation = event.operation}
              {@const status = operation
                ? operationStatus(operation.status)
                : auditStatus(event.result)}
              <tr
                class:clickable={Boolean(operation)}
                onclick={() => operation ? toggle(operation) : undefined}
              >
                <td><TimeAgo value={event.occurred_at} /></td>
                <td>
                  <div class="cell-primary">{event.action}</div>
                  {#if event.message}<div class="cell-sub">{event.message}</div>{/if}
                </td>
                <td>{event.object_label || "—"}</td>
                <td class="cell-sub">{event.actor_name || t("common.field.system")}</td>
                <td><StatusBadge label={status.label} tone={status.tone} /></td>
                <td><StatusBadge label={event.source === "operation" ? t("logs.field.operation") : t("logs.field.audit")} tone="neutral" plain /></td>
                <td class="right">
                  {#if operation?.status === "running" && auth.isAdmin}
                    <button type="button" class="btn danger small"
                            onclick={async (clickEvent) => {
                              clickEvent.stopPropagation();
                              await api.post(`/api/v1/operations/${operation.id}/cancel`);
                              await load();
                            }}>
                      {t("common.action.cancel")}
                    </button>
                  {/if}
                </td>
              </tr>
              {#if operation && expanded === operation.id}
                <tr>
                  <td colspan="7">
                    <div class="steps">
                      {#each operation.steps ?? [] as step (step.position)}
                        <div class="step {step.status}">
                          <strong>{step.position}. {step.name}</strong>
                          <span class="muted small">
                            {step.node_name ? `${step.node_name} · ` : ""}{step.status}
                            {step.message ? ` · ${step.message}` : ""}
                          </span>
                        </div>
                      {/each}
                    </div>
                  </td>
                </tr>
              {/if}
            {/each}
          </tbody>
        </table>
      </div>
    {/if}

  {:else if effectiveTab === "logins"}
    <div class="toolbar">
      <SearchField bind:value={loginQuery} placeholder={t("logs.sign_ins.search")} />
      <select bind:value={loginFilter} class="inline-select flush">
        <option value="all">{t("logs.sign_ins.filter_all")}</option>
        <option value="failed">{t("logs.sign_ins.filter_failed")}</option>
      </select>
      <span class="muted small">{t("logs.count_entries", { count: visibleLogins.length })}</span>
    </div>

    {#if visibleLogins.length === 0}
      <EmptyState title={t("logs.sign_ins.empty")} />
    {:else}
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <SortHeader sort={loginSort} key="time" label={t("common.field.time")} />
              <SortHeader sort={loginSort} key="account" label={t("users.field.account")} />
              <SortHeader sort={loginSort} key="result" label={t("common.field.result")} />
              <SortHeader sort={loginSort} key="reason" label={t("common.field.reason")} class="secondary" />
              <SortHeader sort={loginSort} key="ip" label={t("common.field.ip_address")} />
              <SortHeader sort={loginSort} key="client" label={t("logs.field.client")} class="secondary" />
            </tr>
          </thead>
          <tbody>
            {#each visibleLogins as event, index (index)}
              <tr>
                <td><TimeAgo value={event.occurred_at} /></td>
                <td class="cell-primary">{event.username || "—"}</td>
                <td>
                  <StatusBadge label={loginStatus(event.result).label} tone={loginStatus(event.result).tone} />
                </td>
                <td class="secondary cell-sub">{loginReason(event)}</td>
                <td class="mono">{event.client_ip}</td>
                <td class="secondary cell-sub">{client(event.user_agent)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}

  {:else}
    <div class="toolbar">
      <SearchField bind:value={filter} placeholder={t("logs.system.search")} />
      <select bind:value={level} onchange={() => void load()} class="inline-select flush">
        <option value="">{t("logs.system.level_all")}</option>
        <option value="debug">{t("logs.system.level_debug")}</option>
        <option value="info">{t("logs.system.level_info")}</option>
        <option value="warn">{t("logs.system.level_warn")}</option>
        <option value="error">{t("logs.system.level_error")}</option>
      </select>
      <button type="button" class="btn secondary small" onclick={() => void load()}>{t("common.action.refresh")}</button>
      <span class="muted small">{t("logs.count_lines", { count: logRecords.length })}</span>
    </div>

    {#if logRecords.length === 0}
      <EmptyState title={t("logs.system.empty")} />
    {:else}
      <!-- A table instead of a console imitation: scannable, filterable, and
           context can be expanded instead of squeezed into the row. -->
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <SortHeader sort={logSort} key="time" label={t("logs.field.time")} />
              <SortHeader sort={logSort} key="level" label={t("logs.field.level")} />
              <SortHeader sort={logSort} key="message" label={t("common.field.message")} />
              <th class="secondary">{t("logs.field.context")}</th>
            </tr>
          </thead>
          <tbody>
            {#each sortedLogRecords as record, index (index)}
              {@const attrs = Object.entries(record.attrs ?? {})
                .filter(([key]) => !["time", "level", "msg"].includes(key))}
              <tr class:clickable={attrs.length > 0}
                  onclick={() => (openLog = openLog === record ? null : record)}>
                <td class="mono">{clockTime(record.time)}</td>
                <td>
                  <StatusBadge
                    label={record.level.toUpperCase()}
                    tone={record.level.toLowerCase() === "error" ? "critical"
                      : record.level.toLowerCase() === "warn" ? "warn" : "neutral"}
                    plain
                  />
                </td>
                <td>{record.message}</td>
                <td class="secondary cell-sub">
                  {attrs.slice(0, 2).map(([key, value]) => `${key}=${value}`).join(" ")}
                  {#if attrs.length > 2}<span class="muted"> +{attrs.length - 2}</span>{/if}
                </td>
              </tr>
              {#if openLog === record && attrs.length > 0}
                <tr>
                  <td colspan="4">
                    <ul class="fact-list">
                      {#each attrs as [key, value] (key)}
                        <li><span class="fact-label">{key}</span><span class="mono">{value}</span></li>
                      {/each}
                    </ul>
                  </td>
                </tr>
              {/if}
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  {/if}
</div>
