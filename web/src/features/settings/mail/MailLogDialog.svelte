<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { t } from "$lib/i18n";
  import { api } from "$lib/api/client";
  import { exactTime } from "$lib/formatting/date";
  import Modal from "$lib/components/Modal.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import SearchField from "$lib/components/SearchField.svelte";
  import StatusBadge from "$lib/components/StatusBadge.svelte";
  import {
    logKindLabel, logStatusLabel, logStatusTone, modeLabel, transportLabel, triggerLabel,
    type LogStatus, type MailLogEntry,
  } from "./mail-admin";

  interface Props { open: boolean }
  let { open = $bindable() }: Props = $props();

  type SortKey = "created_at" | "trigger" | "to" | "subject" | "status" | "attempts";
  type Period = "1" | "7" | "30" | "all";

  let entries = $state<MailLogEntry[]>([]);
  let loading = $state(false);
  let failure = $state("");
  let filter = $state("");
  let status = $state<LogStatus | "">("");
  let period = $state<Period>("7");
  let detail = $state<MailLogEntry | null>(null);
  let detailOpen = $state(false);

  async function load() {
    loading = true;
    failure = "";
    try {
      const query = new URLSearchParams();
      if (status) query.set("status", status);
      if (period !== "all") {
        const since = new Date(Date.now() - Number(period) * 86400000);
        query.set("since", since.toISOString());
      }
      const result = await api.get<{ entries: MailLogEntry[] }>(`/api/v1/mail/log?${query.toString()}`);
      entries = result.entries;
    } catch (error) {
      failure = error instanceof Error ? error.message : t("mail.log.load_failed");
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    if (!open) return;
    void status;
    void period;
    void load();
  });

  function recipients(entry: MailLogEntry): string {
    return [...entry.to, ...entry.cc, ...entry.bcc].join(", ");
  }

  const logSort = new TableSort<MailLogEntry>({
    created_at: (entry) => entry.created_at,
    trigger: (entry) => triggerLabel(entry.trigger),
    to: (entry) => recipients(entry),
    subject: (entry) => entry.subject,
    status: (entry) => logStatusLabel(entry.status),
    attempts: (entry) => entry.attempts,
  }, "created_at", ["created_at"]);

  let visible = $derived.by(() => {
    const needle = filter.trim().toLowerCase();
    const rows = entries.filter((entry) => !needle || [
      entry.subject, recipients(entry), triggerLabel(entry.trigger), entry.actor_name,
      entry.message_id, entry.response, logStatusLabel(entry.status),
    ].some((value) => value.toLowerCase().includes(needle)));
    return logSort.apply(rows);
  });

  const columns: [SortKey, string][] = [
    ["created_at", t("common.field.time")],
    ["trigger", t("mail.log.field.trigger")],
    ["to", t("mail.log.field.recipients")],
    ["subject", t("mail.log.field.subject")],
    ["status", t("common.field.status")],
    ["attempts", t("mail.log.field.attempts")],
  ];

  function show(entry: MailLogEntry) {
    detail = entry;
    detailOpen = true;
  }
</script>

<Modal bind:open title={t("mail.log.title")} size="xl" oncancel={() => (open = false)}>
  <div class="mail-log" data-testid="mail-log">
    <div class="mail-log-tools">
      <SearchField bind:value={filter} count={t("common.count_of", { shown: visible.length, total: entries.length })} />
      <select bind:value={status} aria-label={t("common.field.status")}>
        <option value="">{t("mail.log.filter.all_states")}</option>
        <option value="sent">{t("mail.log.status.sent")}</option>
        <option value="simulated">{t("mail.log.status.simulated")}</option>
        <option value="not_sent">{t("mail.log.status.not_sent")}</option>
        <option value="pending">{t("mail.log.status.pending")}</option>
        <option value="failed">{t("mail.log.status.failed")}</option>
        <option value="checked">{t("mail.log.status.checked")}</option>
      </select>
      <select bind:value={period} aria-label={t("mail.log.filter.period")}>
        <option value="1">{t("mail.log.filter.day")}</option>
        <option value="7">{t("mail.log.filter.week")}</option>
        <option value="30">{t("mail.log.filter.month")}</option>
        <option value="all">{t("mail.log.filter.all")}</option>
      </select>
    </div>
    <div class="mail-log-body">
      {#if loading && entries.length === 0}
        <LoadingState what={t("mail.log.title")} rows={4} />
      {:else if failure}
        <p class="message critical">{failure}</p>
      {:else if entries.length === 0}
        <p class="muted">{t("mail.log.empty")}</p>
      {:else}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                {#each columns as [key, label] (key)}
                  <SortHeader sort={logSort} {key} {label} />
                {/each}
              </tr>
            </thead>
            <tbody>
              {#each visible as entry (entry.id)}
                <tr class="clickable" onclick={() => show(entry)}>
                  <td class="nowrap">{exactTime(entry.created_at)}</td>
                  <td><span class="cut" title={triggerLabel(entry.trigger)}>{triggerLabel(entry.trigger)}</span></td>
                  <td><span class="cut" title={recipients(entry)}>{recipients(entry) || "–"}</span></td>
                  <td><span class="cut" title={entry.subject}>{entry.subject || logKindLabel(entry.kind)}</span></td>
                  <td><StatusBadge label={logStatusLabel(entry.status)} tone={logStatusTone(entry.status)} plain /></td>
                  <td class="right">{entry.attempts}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>
  </div>
</Modal>

<Modal bind:open={detailOpen} title={t("mail.log.detail_title")} size="l" oncancel={() => (detailOpen = false)}>
  {#if detail}
    <ul class="fact-list mail-log-detail">
      <li><span class="fact-label">{t("common.field.time")}</span><span>{exactTime(detail.created_at)}</span></li>
      <li><span class="fact-label">{t("mail.log.field.kind")}</span><span>{logKindLabel(detail.kind)}</span></li>
      <li><span class="fact-label">{t("mail.log.field.trigger")}</span><span>{triggerLabel(detail.trigger)}</span></li>
      <li><span class="fact-label">{t("mail.log.field.actor")}</span><span>{detail.actor_name || "–"}</span></li>
      <li><span class="fact-label">{t("mail.log.field.sender")}</span><span>{detail.from_name ? `${detail.from_name} <${detail.from_email}>` : detail.from_email || "–"}</span></li>
      <li><span class="fact-label">{t("mail.log.field.to")}</span><span>{detail.to.join(", ") || "–"}</span></li>
      <li><span class="fact-label">{t("mail.log.field.cc")}</span><span>{detail.cc.join(", ") || "–"}</span></li>
      <li><span class="fact-label">{t("mail.log.field.bcc")}</span><span>{detail.bcc.join(", ") || "–"}</span></li>
      <li><span class="fact-label">{t("mail.field.reply_to")}</span><span>{detail.reply_to || "–"}</span></li>
      <li><span class="fact-label">{t("mail.log.field.subject")}</span><span>{detail.subject || "–"}</span></li>
      <li><span class="fact-label">{t("mail.log.field.message_id")}</span><span class="mono">{detail.message_id || "–"}</span></li>
      <li><span class="fact-label">{t("mail.field.transport")}</span><span>{transportLabel(detail.transport)}</span></li>
      <li><span class="fact-label">{t("mail.field.mode")}</span><span>{detail.mode ? modeLabel(detail.mode) : "–"}</span></li>
      <li><span class="fact-label">{t("common.field.status")}</span><span>{logStatusLabel(detail.status)}</span></li>
      <li><span class="fact-label">{t("mail.log.field.attempts")}</span><span>{detail.attempts}</span></li>
      <li><span class="fact-label">{t("mail.log.field.response")}</span><span class="mono wrap">{detail.response || "–"}</span></li>
      <li><span class="fact-label">{t("mail.log.field.attachments")}</span><span>{detail.attachments.length ? `${detail.attachments.length}: ${detail.attachments.join(", ")}` : "–"}</span></li>
    </ul>
  {/if}
</Modal>

<style>
  .mail-log { display: grid; gap: .8rem; }
  .mail-log-tools { display: flex; gap: .6rem; align-items: center; flex-wrap: wrap; }
  .mail-log-tools select { width: 11rem; }
  .mail-log-body { height: calc(min(70vh, 720px) - 4.5rem); overflow: auto; }
  .nowrap { white-space: nowrap; }
  .right { text-align: right; }
  .mail-log-detail { margin: 0; }
  .mail-log-detail .fact-label { min-width: 11rem; }
  .wrap { overflow-wrap: anywhere; }
</style>
