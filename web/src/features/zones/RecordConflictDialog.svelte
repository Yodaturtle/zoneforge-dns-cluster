<script lang="ts">
  import { t } from "$lib/i18n";
  import Modal from "$lib/components/Modal.svelte";

  interface Props {
    open: boolean;
    name: string;
    type: string;
    busy?: boolean;
    onappend: () => void;
    onreplace: () => void;
    oncancel: () => void;
  }

  let {
    open = $bindable(), name, type, busy = false, onappend, onreplace, oncancel,
  }: Props = $props();
</script>

<Modal
  bind:open
  title={t("records.conflict.title")}
  {busy}
  onconfirm={onappend}
  {oncancel}
>
  <p>
    {t("records.conflict.question", { name, type })}
  </p>

  <ul class="fact-list">
    <li>
      <span class="fact-label">{t("records.conflict.append")}</span>
      <span>{t("records.conflict.append_hint")}</span>
    </li>
    <li>
      <span class="fact-label">{t("records.conflict.overwrite")}</span>
      <span>{t("records.conflict.overwrite_hint")}</span>
    </li>
  </ul>

  {#snippet footer()}
    <button type="button" class="btn ghost" data-cancel onclick={oncancel}>{t("common.action.cancel")}</button>
    <button type="button" class="btn secondary" disabled={busy} onclick={onreplace}>
      {busy ? "…" : t("records.conflict.overwrite")}
    </button>
    <button type="submit" class="btn primary" data-confirm disabled={busy}>
      {busy ? "…" : t("records.conflict.append")}
    </button>
  {/snippet}
</Modal>
