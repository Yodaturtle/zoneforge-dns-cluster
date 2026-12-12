<script lang="ts">
  import { t } from "$lib/i18n";
  import type { Node } from "$lib/api/types";
  import Modal from "$lib/components/Modal.svelte";
  import Field from "$lib/components/Field.svelte";
  import { createCertificate, type Certificate } from "./infrastructure.api";

  interface Props {
    open: boolean;
    nodes: Node[];
    oncreated: () => void;
  }

  let { open = $bindable(), nodes, oncreated }: Props = $props();

  let name = $state("");
  let addresses = $state("");
  let extraNames = $state("");
  let assignTo = $state("");
  let validYears = $state(10);

  let busy = $state(false);
  let error = $state("");
  let created = $state<Certificate | null>(null);
  let privateKey = $state("");
  let downloaded = $state(false);
  let closeWarned = $state(false);

  $effect(() => {
    if (!open) return;

    name = "";
    addresses = "";
    extraNames = "";
    assignTo = "";
    validYears = 10;
    created = null;
    privateKey = "";
    downloaded = false;
    closeWarned = false;
    error = "";
  });

  /** Copies the address used by one node into the certificate form. */
  function prefill(node: Node) {
    assignTo = node.id;
    name = `api-${node.name}`;

    let host = node.transfer_address;
    try {
      host = new URL(node.api_url).hostname || host;
    } catch {
      // Keep the transfer address as a useful fallback for incomplete URLs.
    }

    if (/^[\d.]+$/.test(host) || host.includes(":")) {
      addresses = host;
      extraNames = "";
    } else {
      extraNames = host;
      addresses = "";
    }
  }

  let ipList = $derived(
    addresses.split(/[\s,]+/).map((entry) => entry.trim()).filter(Boolean));

  let nameList = $derived(
    extraNames.split(/[\s,]+/).map((entry) => entry.trim()).filter(Boolean));

  // Prefer a hostname because local host overrides keep that name in TLS SNI.
  // Direct IP access remains supported for installations that intentionally use it.
  let commonName = $derived(nameList[0] ?? ipList[0] ?? "");

  async function submit() {
    error = "";

    if (!commonName) {
      error = t("certificates.error.name_required");
      return;
    }

    busy = true;
    try {
      const result = await createCertificate({
        name: name.trim() || commonName,
        common_name: commonName,
        extra_names: nameList,
        ip_addresses: ipList,
        valid_days: Math.round(validYears * 365),
      });

      created = result.certificate;
      privateKey = result.private_key;
      oncreated();
    } catch (caught) {
      error = caught instanceof Error ? caught.message : t("certificates.error.create_failed");
    } finally {
      busy = false;
    }
  }

  function saveFile(content: string, filename: string) {
    const url = URL.createObjectURL(new Blob([content], { type: "application/x-pem-file" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    link.click();
    URL.revokeObjectURL(url);
  }

  function saveBoth() {
    if (!created) return;
    const base = created.name.replace(/[^a-zA-Z0-9.-]/g, "_");
    saveFile(created.certificate, `${base}.cert.pem`);
    saveFile(privateKey, `${base}.key.pem`);
    downloaded = true;
  }

  // Closing without download loses nothing - both parts can be downloaded
  // again from the overview. A hint is enough.
  function close() {
    if (created && !downloaded && !closeWarned) {
      closeWarned = true;
      return;
    }
    open = false;
  }
</script>

<Modal
  bind:open
  title={created ? t("certificates.created.title") : t("certificates.action.create")}
  wide
  confirmLabel={created ? undefined : t("common.action.generate")}
  cancelLabel={created ? t("common.action.done") : t("common.action.cancel")}
  {busy}
  onconfirm={submit}
  oncancel={close}
>
  {#if !created}
    {#if nodes.length > 0}
      <Field
        label={t("certificates.form.take_from_node")}
        hint={t("certificates.form.template_hint")}
      >
        <select value={assignTo} onchange={(event) => {
          const node = nodes.find((entry) => entry.id === event.currentTarget.value);
          if (node) prefill(node);
        }}>
          <option value="">{t("certificates.form.take_nothing")}</option>
          {#each nodes as node (node.id)}
            <option value={node.id}>{node.name}</option>
          {/each}
        </select>
      </Field>
    {/if}

    <Field
      label={t("certificates.form.hostnames")}
      hint={t("certificates.form.hostnames_hint")}
    >
      <input type="text" bind:value={extraNames} placeholder={t("example.node_hostname")} />
    </Field>

    <Field label={t("common.field.name")} optional hint={t("certificates.form.label_hint")}>
      <input type="text" bind:value={name} placeholder={t("example.certificate_name")} />
    </Field>

    <details class="panel">
      <summary>{t("certificates.form.extra_ips")}</summary>
      <div class="panel-body">
        <Field
          label={t("certificates.form.ip_addresses")}
          optional
          hint={t("certificates.form.ips_hint")}
        >
          <input type="text" bind:value={addresses} placeholder="203.0.113.10" />
        </Field>
      </div>
    </details>

    <Field
      label={t("certificates.form.validity_years")}
      hint={t("certificates.form.validity_hint")}
    >
      <input type="number" bind:value={validYears} min="1" max="20" />
    </Field>

    {#if commonName}
      <ul class="fact-list">
        <li><span class="fact-label">{t("certificates.field.valid_for")}</span><span>{[...nameList, ...ipList].join(", ")}</span></li>
        <li>
          <span class="fact-label">{t("common.field.after")}</span>
          <span>{t("certificates.created.trusted_everywhere")}</span>
        </li>
      </ul>
    {/if}

    {#if error}
      <p class="message error">{error}</p>
    {/if}

  {:else}
    {#if closeWarned}
      <p class="message warn">
        {t("certificates.created.not_downloaded")}
      </p>
    {/if}

    <ul class="fact-list">
      <li><span class="fact-label">{t("certificates.field.valid_for")}</span><span>{created.names.join(", ")}</span></li>
      <li><span class="fact-label">{t("certificates.field.valid_until")}</span><span>{created.not_after.slice(0, 10)}</span></li>
      <li><span class="fact-label">{t("certificates.field.fingerprint")}</span><span class="mono small">{created.fingerprint}</span></li>
    </ul>

    <div class="row no-space-above">
      <button type="button" class="btn primary" onclick={saveBoth}>
        {t("certificates.created.download_both")}
      </button>
    </div>

    <p class="section-hint">
      {t("certificates.created.install_hint")}
    </p>
  {/if}
</Modal>
