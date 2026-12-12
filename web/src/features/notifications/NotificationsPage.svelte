<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { t } from "$lib/i18n";
  import { mailMode, type MailMode } from "$lib/stores/mail.store.svelte";
  import { logStatusLabel, logStatusTone, type LogStatus } from "$features/settings/mail/mail-admin";
  import ConfirmDialog from "$lib/components/ConfirmDialog.svelte";
  import { api } from "$lib/api/client";
  import SearchField from "$lib/components/SearchField.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";

  import PageHeader from "$lib/components/PageHeader.svelte";
  import StatusBadge from "$lib/components/StatusBadge.svelte";
  import TimeAgo from "$lib/components/TimeAgo.svelte";
  import EmptyState from "$lib/components/EmptyState.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import Modal from "$lib/components/Modal.svelte";
  import Field from "$lib/components/Field.svelte";
  import Tabs from "$lib/components/Tabs.svelte";

  interface WebhookTarget {
    id: string;
    name: string;
    url: string;
    events: string;
    enabled: boolean;
    last_status: string;
    last_sent_at: string;
    has_secret: boolean;
  }

  interface EmailTarget {
    id: string;
    name: string;
    recipients: string[];
    events: string[];
    enabled: boolean;
    last_status: string;
    last_sent_at: string;
  }

  const EVENT_LABELS: Record<string, string> = {
    "node.down": t("nodes.state.unreachable"),
    "node.recovered": t("notify.event.node_recovered"),
    "cluster.problem": t("notify.event.cluster_problem"),
    "cluster.recovered": t("notify.event.cluster_recovered"),
    "zone.out_of_sync": t("notify.event.zone_out_of_sync"),
    "zone.recovered": t("notify.event.zone_recovered"),
    "zone.split_brain": t("notify.event.split_brain"),
    "operation.failed": t("notify.event.operation_failed"),
    "dnssec.problem": t("notify.event.dnssec_problem"),
  };

  const TAB_ITEMS = [
    { id: "email", label: t("notifications.tab.email") },
    { id: "webhooks", label: t("notify.webhooks.title") },
  ];

  let activeTab = $state("email");
  let webhooks = $state<WebhookTarget[]>([]);
  let emailTargets = $state<EmailTarget[]>([]);
  let events = $state<string[]>([]);
  let mailState = $state<MailMode>("off");
  let mailConfigured = $state(false);
  let testTarget = $state<EmailTarget | null>(null);
  let testOpen = $state(false);
  let testBusy = $state(false);
  let loading = $state(true);
  let busy = $state(false);
  let filter = $state("");

  let emailModalOpen = $state(false);
  let emailEditingId = $state("");
  let emailName = $state("");
  let emailRecipients = $state("");
  let emailSelected = $state<string[]>([]);

  let webhookModalOpen = $state(false);
  let webhookEditing = $state<WebhookTarget | null>(null);
  let webhookClearSecret = $state(false);
  let webhookName = $state("");
  let webhookUrl = $state("");
  let webhookSecret = $state("");
  let webhookSelected = $state<string[]>([]);

  async function load() {
    loading = true;
    try {
      const [emailResult, webhookResult] = await Promise.all([
        api.get<{ targets: EmailTarget[]; events: string[]; mail_mode: MailMode; mail_configured: boolean }>("/api/v1/notifications/email"),
        api.get<{ targets: WebhookTarget[]; events: string[] }>("/api/v1/notifications"),
      ]);
      emailTargets = emailResult.targets ?? [];
      webhooks = webhookResult.targets ?? [];
      events = emailResult.events?.length ? emailResult.events : (webhookResult.events ?? []);
      mailState = emailResult.mail_mode;
      mailConfigured = emailResult.mail_configured;
      mailMode.set(emailResult.mail_mode);
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("notify.error.load_failed"));
    } finally {
      loading = false;
    }
  }

  $effect(() => { void load(); });

  function toggleEmailEvent(event: string) {
    emailSelected = emailSelected.includes(event)
      ? emailSelected.filter((entry) => entry !== event)
      : [...emailSelected, event];
  }

  function toggleWebhookEvent(event: string) {
    webhookSelected = webhookSelected.includes(event)
      ? webhookSelected.filter((entry) => entry !== event)
      : [...webhookSelected, event];
  }

  function splitRecipients(value: string): string[] {
    return value.split(/[;,\n]+/).map((entry) => entry.trim()).filter(Boolean);
  }

  function openNewEmailTarget() {
    emailEditingId = "";
    emailName = "";
    emailRecipients = "";
    emailSelected = [];
    emailModalOpen = true;
  }

  function openEmailTarget(target: EmailTarget) {
    emailEditingId = target.id;
    emailName = target.name;
    emailRecipients = target.recipients.join("\n");
    emailSelected = [...(target.events ?? [])];
    emailModalOpen = true;
  }

  async function saveEmailTarget() {
    busy = true;
    try {
      const payload = {
        name: emailName.trim(),
        recipients: splitRecipients(emailRecipients),
        events: emailSelected,
      };
      if (emailEditingId) {
        await api.put(`/api/v1/notifications/email/${emailEditingId}`, payload);
        toasts.ok(t("notify.email.list_saved"));
      } else {
        await api.post("/api/v1/notifications/email", payload);
        toasts.ok(t("notify.email.list_created"));
      }
      emailModalOpen = false;
      emailEditingId = "";
      emailName = "";
      emailRecipients = "";
      emailSelected = [];
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("notify.email.save_failed"));
    } finally {
      busy = false;
    }
  }

  function openWebhook(target: WebhookTarget | null) {
    webhookEditing = target;
    webhookName = target?.name ?? "";
    webhookUrl = target?.url ?? "";
    webhookSecret = "";
    webhookClearSecret = false;
    webhookSelected = target?.events ? target.events.split(",").filter(Boolean) : [];
    webhookModalOpen = true;
  }

  async function saveWebhook() {
    busy = true;
    const editing = webhookEditing;
    try {
      const payload = {
        name: webhookName.trim(),
        url: webhookUrl.trim(),
        secret: webhookClearSecret ? "" : webhookSecret,
        events: webhookSelected,
      };
      if (editing) {
        await api.put(`/api/v1/notifications/${editing.id}`, { ...payload, clear_secret: webhookClearSecret });
        toasts.ok(t("notify.webhooks.saved"));
      } else {
        await api.post("/api/v1/notifications", payload);
        toasts.ok(t("notify.webhooks.created"));
      }
      webhookModalOpen = false;
      webhookSecret = "";
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message
        : t(editing ? "notify.webhooks.save_failed" : "notify.webhooks.create_failed"));
    } finally {
      busy = false;
    }
  }

  function askTestEmailTarget(target: EmailTarget) {
    testTarget = target;
    testOpen = true;
  }

  async function testEmailTarget() {
    if (!testTarget) return;
    testBusy = true;
    try {
      const result = await api.post<{ note: string; status: string }>(`/api/v1/notifications/email/${testTarget.id}/test`);
      toasts.ok(`${result.note} ${logStatusLabel(result.status as LogStatus)}`);
      testOpen = false;
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("notify.email.test_failed"));
    } finally {
      testBusy = false;
    }
  }

  function mailModeNotice(mode: MailMode): string {
    if (mode === "off") return t("mail.dialog.off");
    if (mode === "simulation") return t("mail.dialog.simulation");
    return t("mail.dialog.live");
  }

  type RemoveRequest =
    | { kind: "email"; target: EmailTarget }
    | { kind: "webhook"; target: WebhookTarget };
  let removeRequest = $state<RemoveRequest | null>(null);
  let removeOpen = $state(false);
  let removeBusy = $state(false);

  function askRemove(request: RemoveRequest) {
    removeRequest = request;
    removeOpen = true;
  }

  async function confirmRemove() {
    const request = removeRequest;
    if (!request) return;
    removeBusy = true;
    try {
      if (request.kind === "email") {
        await api.delete(`/api/v1/notifications/email/${request.target.id}`);
        toasts.ok(t("notify.email.removed"));
      } else {
        await api.delete(`/api/v1/notifications/${request.target.id}`);
        toasts.ok(t("notify.webhooks.removed"));
      }
      removeOpen = false;
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message
        : t(request.kind === "email" ? "notify.email.remove_failed" : "notify.webhooks.remove_failed"));
    } finally {
      removeBusy = false;
    }
  }

  async function testWebhook(id: string) {
    try {
      const result = await api.post<{ note: string }>(`/api/v1/notifications/${id}/test`);
      toasts.ok(result.note);
      setTimeout(() => void load(), 1200);
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("notify.test_failed"));
    }
  }


  const emailSort = new TableSort<EmailTarget>({
    name: (target) => target.name,
    recipients: (target) => target.recipients.length,
    events: (target) => eventText(target.events),
    delivery: (target) => target.last_sent_at,
  }, "name", ["delivery"]);
  const webhookSort = new TableSort<WebhookTarget>({
    name: (target) => target.name,
    url: (target) => target.url,
    events: (target) => eventText(target.events),
    delivery: (target) => target.last_sent_at,
  }, "name", ["delivery"]);

  let visibleEmailTargets = $derived.by(() => {
    const needle = filter.trim().toLowerCase();
    return emailSort.apply(needle ? emailTargets.filter((target) => [target.name, target.recipients.join(" "), (target.events ?? []).join(" "), target.last_status]
      .some((value) => value.toLowerCase().includes(needle))) : emailTargets);
  });

  let visibleWebhooks = $derived.by(() => {
    const needle = filter.trim().toLowerCase();
    return webhookSort.apply(needle ? webhooks.filter((target) => [target.name, target.url, target.events, target.last_status]
      .some((value) => (value ?? "").toLowerCase().includes(needle))) : webhooks);
  });

  function webhookTone(status: string): "ok" | "warn" | "critical" | "neutral" {
    if (!status) return "neutral";
    if (status.startsWith("http 2")) return "ok";
    if (status === "unreachable" || status === "invalid url") return "critical";
    return "warn";
  }

  function emailTone(status: string): "ok" | "warn" | "critical" | "neutral" {
    return status ? logStatusTone(status as LogStatus) : "neutral";
  }

  function eventText(selectedEvents: string[] | string | null | undefined): string {
    const values = Array.isArray(selectedEvents)
      ? selectedEvents
      : (selectedEvents ?? "").split(",").filter(Boolean);
    if (values.length === 0) return t("common.filter.all_lower");
    return values.map((event) => EVENT_LABELS[event] ?? event).join(", ");
  }
</script>

<PageHeader title={t("nav.notifications")} subtitle={t("notify.subtitle")} />

<div class="page-body">
  <Tabs tabs={TAB_ITEMS} active={activeTab} onselect={(id) => { activeTab = id; filter = ""; }} />

  {#if activeTab === "email"}
    <div class="toolbar">
      <SearchField bind:value={filter} placeholder={t("notify.email.search")} />
      <span class="muted small">{t("common.count_of", { shown: visibleEmailTargets.length, total: emailTargets.length })}</span>
    </div>
    <div class="list-primary-action">
      <button type="button" class="btn primary" onclick={openNewEmailTarget}>{t("notify.email.create_list")}</button>
      {#if !mailConfigured || mailState !== "live"}
        <span class="muted small">{mailModeNotice(mailState)}</span>
      {/if}
    </div>

    {#if loading}
      <LoadingState what={t("notify.email.title")} rows={3} />
    {:else if emailTargets.length === 0}
      <EmptyState
        title={t("notify.email.empty")}
        description={t("notify.email.empty_hint")}
      >
        {#snippet actions()}
          <button type="button" class="btn primary" onclick={openNewEmailTarget}>{t("notify.email.create_list")}</button>
        {/snippet}
      </EmptyState>
    {:else}
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <SortHeader sort={emailSort} key="name" label={t("common.field.name")} />
              <SortHeader sort={emailSort} key="recipients" label={t("notify.email.recipients")} />
              <SortHeader sort={emailSort} key="events" label={t("logs.tab.events")} />
              <SortHeader sort={emailSort} key="delivery" label={t("notify.last_delivery")} />
              <th class="right"></th>
            </tr>
          </thead>
          <tbody>
            {#each visibleEmailTargets as target (target.id)}
              <tr class="clickable" onclick={() => openEmailTarget(target)}>
                <td class="cell-primary">{target.name}</td>
                <td class="cell-sub">{target.recipients.join(", ")}</td>
                <td class="cell-sub">{eventText(target.events)}</td>
                <td>
                  <StatusBadge label={target.last_status ? logStatusLabel(target.last_status as LogStatus) : t("notifications.nothing_sent")} tone={emailTone(target.last_status)} />
                  <div class="cell-sub"><TimeAgo value={target.last_sent_at} /></div>
                </td>
                <td class="right action-cell" onclick={(event) => event.stopPropagation()}>
                  <button type="button" class="btn secondary small" onclick={() => openEmailTarget(target)}>{t("common.action.edit")}</button>
                  <button type="button" class="btn secondary small" onclick={() => askTestEmailTarget(target)}>{t("notify.send_test")}</button>
                  <button type="button" class="btn danger small" onclick={() => askRemove({ kind: "email", target })}>{t("common.action.remove")}</button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  {:else}
    <div class="toolbar">
      <SearchField bind:value={filter} placeholder={t("notify.webhooks.search")} />
      <span class="muted small">{t("common.count_of", { shown: visibleWebhooks.length, total: webhooks.length })}</span>
    </div>
    <div class="list-primary-action"><button type="button" class="btn primary" onclick={() => openWebhook(null)}>{t("notify.webhooks.create")}</button></div>

    {#if loading}
      <LoadingState what={t("notify.webhooks.title")} rows={3} />
    {:else if webhooks.length === 0}
      <EmptyState title={t("notify.webhooks.empty")} description={t("notify.webhooks.empty_hint")}>
        {#snippet actions()}
          <button type="button" class="btn primary" onclick={() => openWebhook(null)}>{t("notify.webhooks.create")}</button>
        {/snippet}
      </EmptyState>
    {:else}
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <SortHeader sort={webhookSort} key="name" label={t("common.field.name")} />
              <SortHeader sort={webhookSort} key="url" label={t("common.field.target")} />
              <SortHeader sort={webhookSort} key="events" label={t("logs.tab.events")} />
              <SortHeader sort={webhookSort} key="delivery" label={t("notify.last_delivery")} />
              <th class="right"></th>
            </tr>
          </thead>
          <tbody>
            {#each visibleWebhooks as target (target.id)}
              <tr class="clickable" onclick={() => openWebhook(target)}>
                <td class="cell-primary">{target.name}</td>
                <td class="cell-sub mono">{target.url}</td>
                <td class="cell-sub">{eventText(target.events)}</td>
                <td>
                  <StatusBadge label={target.last_status || t("notifications.nothing_sent")} tone={webhookTone(target.last_status)} />
                  <div class="cell-sub"><TimeAgo value={target.last_sent_at} /></div>
                </td>
                <td class="right action-cell" onclick={(event) => event.stopPropagation()}>
                  <button type="button" class="btn secondary small" onclick={() => openWebhook(target)}>{t("common.action.edit")}</button>
                  <button type="button" class="btn secondary small" onclick={() => void testWebhook(target.id)}>{t("notify.send_test")}</button>
                  <button type="button" class="btn danger small" onclick={() => askRemove({ kind: "webhook", target })}>{t("common.action.remove")}</button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  {/if}
</div>

<Modal bind:open={emailModalOpen}
       title={emailEditingId ? t("notify.email.edit_list") : t("notify.email.create_list_title")}
       size="l" confirmLabel={emailEditingId ? t("common.action.save") : t("common.action.create")} {busy}
       onconfirm={saveEmailTarget} oncancel={() => (emailModalOpen = false)}>
  <Field label={t("common.field.name")}><input type="text" bind:value={emailName} maxlength="64" placeholder={t("notify.email.example_name")} /></Field>
  <Field label={t("notify.email.recipients")} hint={t("notify.email.recipients_hint")}>
    <textarea bind:value={emailRecipients} rows="4" placeholder={t("notify.email.recipients_placeholder")}></textarea>
  </Field>
  <Field label={t("logs.tab.events")} hint={t("notify.email.all_events_hint")}>
    <div class="checkbox-grid">
      {#each events as event (event)}
        <label class="checkbox">
          <input type="checkbox" checked={emailSelected.includes(event)} onchange={() => toggleEmailEvent(event)} />
          <span>{EVENT_LABELS[event] ?? event}</span>
        </label>
      {/each}
    </div>
  </Field>
</Modal>

<Modal bind:open={webhookModalOpen} title={webhookEditing ? t("notify.webhooks.edit") : t("notify.webhooks.create")} size="l"
       confirmLabel={webhookEditing ? t("common.action.save") : t("common.action.create")} {busy}
       onconfirm={saveWebhook} oncancel={() => (webhookModalOpen = false)}>
  <Field label={t("common.field.name")}><input type="text" bind:value={webhookName} maxlength="64" /></Field>
  <Field label={t("common.field.url")} hint={t("notify.webhooks.payload_hint")}>
    <input type="url" bind:value={webhookUrl} placeholder={t("notify.webhooks.url_placeholder")} />
  </Field>
  <Field label={t("logs.tab.events")} hint={t("notify.webhooks.all_events_hint")}>
    <div class="checkbox-grid">
      {#each events as event (event)}
        <label class="checkbox">
          <input type="checkbox" checked={webhookSelected.includes(event)} onchange={() => toggleWebhookEvent(event)} />
          <span>{EVENT_LABELS[event] ?? event}</span>
        </label>
      {/each}
    </div>
  </Field>
  <Field label={t("notify.webhooks.secret")} optional
         hint={webhookEditing?.has_secret ? t("notify.webhooks.secret_keep_hint") : t("notify.webhooks.secret_hint")}>
    <input type="password" bind:value={webhookSecret} autocomplete="off" disabled={webhookClearSecret} />
  </Field>
  {#if webhookEditing?.has_secret}
    <label class="checkbox">
      <input type="checkbox" bind:checked={webhookClearSecret} />
      <span>{t("notify.webhooks.clear_secret")}</span>
    </label>
  {/if}
</Modal>

<ConfirmDialog
  bind:open={removeOpen}
  title={removeRequest?.kind === "webhook" ? t("notify.webhooks.remove_title") : t("notify.email.remove_title")}
  facts={removeRequest
    ? removeRequest.kind === "email"
      ? [[t("common.field.name"), removeRequest.target.name], [t("notify.email.recipients"), String(removeRequest.target.recipients.length)]]
      : [[t("common.field.name"), removeRequest.target.name], [t("common.field.target"), removeRequest.target.url]]
    : []}
  warning={t("notify.remove_warning")}
  confirmLabel={t("common.action.remove")}
  danger
  busy={removeBusy}
  onconfirm={() => void confirmRemove()}
  oncancel={() => (removeOpen = false)}
/>

<ConfirmDialog
  bind:open={testOpen}
  title={t("notify.email.test_title")}
  facts={testTarget ? [[t("notify.email.recipients"), String(testTarget.recipients.length)], [t("mail.field.mode"), mailModeNotice(mailState)]] : []}
  confirmLabel={t("notify.send_test")}
  busy={testBusy}
  onconfirm={() => void testEmailTarget()}
  oncancel={() => (testOpen = false)}
/>

<style>
  .action-cell { white-space: nowrap; }
  .action-cell .btn + .btn { margin-left: .35rem; }
</style>
