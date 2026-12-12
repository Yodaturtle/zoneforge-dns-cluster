<script lang="ts">
  import { t } from "$lib/i18n";
  import { api, ApiError } from "$lib/api/client";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import Modal from "$lib/components/Modal.svelte";

  interface Props {
    open: boolean;
    transport: string;
  }

  let { open = $bindable(), transport }: Props = $props();

  let recipient = $state("");
  let busy = $state(false);
  let failure = $state("");

  $effect(() => {
    if (open) failure = "";
  });

  async function send() {
    const address = recipient.trim();
    if (!address) {
      failure = t("mail.test.recipient_required");
      return;
    }
    busy = true;
    failure = "";
    try {
      await api.post("/api/v1/mail/test", { recipient: address });
      toasts.ok(t("mail.test.sent", { recipient: address }));
      open = false;
    } catch (error) {
      failure = error instanceof ApiError || error instanceof Error ? error.message : t("mail.test.failed");
    } finally {
      busy = false;
    }
  }
</script>

<Modal bind:open size="s" title={t("mail.test.title")} confirmLabel={t("mail.test.send")} {busy}
  onconfirm={send} oncancel={() => (open = false)}>
  <div class="test-mail">
    <label>
      <span>{t("mail.field.recipient")}</span>
      <input type="email" bind:value={recipient} placeholder={t("example.recipient")} autocomplete="off" data-testid="mail-test-recipient" />
    </label>
    <ul class="fact-list">
      <li><span class="fact-label">{t("mail.field.transport")}</span><span>{transport}</span></li>
      <li><span class="fact-label">{t("mail.field.mode")}</span><span>{t("mail.test.always_real")}</span></li>
    </ul>
    {#if failure}<p class="message critical" data-testid="mail-test-failure">{failure}</p>{/if}
  </div>
</Modal>

<style>
  .test-mail { display: grid; gap: .9rem; }
  .test-mail label { display: grid; gap: .3rem; font-size: 12.5px; font-weight: 550; }
  .test-mail :global(.message), .test-mail .fact-list { margin: 0; }
</style>
