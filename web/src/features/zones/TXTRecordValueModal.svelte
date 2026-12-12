<script lang="ts">
  import { t } from "$lib/i18n";
  import type { RRset } from "$lib/api/types";
  import Modal from "$lib/components/Modal.svelte";
  import Field from "$lib/components/Field.svelte";
  import TemplateValueInput from "./TemplateValueInput.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import { saveTXTRecordValue } from "./zones.api";

  interface Props {
    open: boolean;
    zoneId: string;
    zoneName: string;
    rrset: RRset | null;
    content: string;
    onsaved: () => void;
  }

  let { open = $bindable(), zoneId, zoneName, rrset, content, onsaved }: Props = $props();

  let value = $state("");
  let error = $state("");
  let busy = $state(false);

  $effect(() => {
    if (!open || !rrset) return;
    value = content;
    error = "";
    busy = false;
  });

  async function submit() {
    if (!rrset) return;
    error = "";
    if (value === "") {
      error = t("records.txt.value_required");
      return;
    }

    busy = true;
    try {
      await saveTXTRecordValue(zoneId, rrset.relative, rrset.ttl, content, value);
      toasts.ok(t("records.txt.saved"));
      open = false;
      onsaved();
    } catch (caught) {
      error = caught instanceof Error ? caught.message : t("records.txt.save_failed");
    } finally {
      busy = false;
    }
  }
</script>

<Modal
  bind:open
  title={rrset ? t("records.txt.edit_title", { name: rrset.relative }) : t("records.txt.edit_value")}
  confirmLabel={t("common.action.save")}
  {busy}
  onconfirm={submit}
  oncancel={() => (open = false)}
>
  {#if rrset}
    <Field
      label={t("common.field.name")}
      hint={t("records.txt.name_shared")}
    >
      <div class="name-input">
        <input class="readonly-control" type="text" value={rrset.relative} readonly />
        <span class="name-suffix">.{zoneName}</span>
      </div>
    </Field>

    <Field label={t("common.field.type")}>
      <input class="readonly-control" type="text" value={t("records.txt.type_display")} readonly />
    </Field>

    <Field
      label={t("records.field.ttl_long")}
      hint={t("records.txt.ttl_shared")}
    >
      <div class="ttl-input">
        <input class="readonly-control" type="number" value={rrset.ttl} readonly />
      </div>
    </Field>

    <Field
      label={t("common.field.value")}
      hint={t("records.txt.single_only")}
    >
      <TemplateValueInput
        {value}
        templates={[]}
        multiline
        rows={6}
        ariaLabel={t("records.field.txt_value")}
        onvalue={(next) => (value = next)}
      />
    </Field>
  {/if}

  {#if error}
    <p class="message error">{error}</p>
  {/if}
</Modal>

<style>
  .readonly-control {
    background: var(--surface-sunken);
    color: var(--text-muted);
    cursor: default;
  }
  .readonly-control:focus {
    border-color: var(--border-strong);
    box-shadow: none;
  }
</style>
