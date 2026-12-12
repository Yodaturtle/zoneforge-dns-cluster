<script lang="ts">
  import { t } from "$lib/i18n";
  import type { Node } from "$lib/api/types";
  import Modal from "$lib/components/Modal.svelte";
  import Field from "$lib/components/Field.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import { ApiError } from "$lib/api/client";
  import { createNode, setNodeActive, transferAddressWarning, updateNode, type SelftestResult } from "./infrastructure.api";

  interface Props {
    open: boolean;
    /** Null when creating. */
    node: Node | null;
    nodes: Node[];
    onsaved: () => void;
    /** A running node's check failed after its connection was changed. */
    oncheckfailed?: (node: Node, selftest: SelftestResult) => void;
  }

  let { open = $bindable(), node, nodes, onsaved, oncheckfailed }: Props = $props();
  let activate = $state(true);

  let name = $state("");
  let apiUrl = $state("");
  let apiKey = $state("");
  let serverId = $state("localhost");
  let transferAddress = $state("");
  let description = $state("");
  let verifyTls = $state(true);
  let error = $state("");
  let busy = $state(false);

  $effect(() => {
    if (!open) return;

    name = node?.name ?? "";
    apiUrl = node?.api_url ?? "";
    apiKey = "";
    serverId = node?.server_id ?? "localhost";
    transferAddress = node?.transfer_address ?? "";
    description = node?.description ?? "";
    verifyTls = node?.verify_tls ?? true;
    activate = true;
    error = "";
  });

  let transferWarning = $derived(transferAddressWarning(transferAddress, nodes));

  let usesTls = $derived(apiUrl.trim().toLowerCase().startsWith("https://"));


  async function submit() {
    error = "";
    busy = true;

    try {
      if (node) {
        const result = await updateNode(node.id, {
          name: name.trim(), api_url: apiUrl.trim(),
          transfer_address: transferAddress.trim(),
          description: description.trim(),
          server_id: serverId.trim(),
          ...(apiKey ? { api_key: apiKey } : {}),
        });
        if (result.selftest && !result.selftest.ok) {
          oncheckfailed?.(result.node, result.selftest);
        } else {
          toasts.ok(t("nodes.message.saved"));
        }
      } else {
        const result = await createNode({
          name: name.trim(), api_url: apiUrl.trim(), api_key: apiKey,
          server_id: serverId.trim(),
          transfer_address: transferAddress.trim(),
          description: description.trim(), verify_tls: verifyTls,
        });

        if (activate) {
          try {
            const switched = await setNodeActive(result.node.id, true);
            toasts.ok(switched.selftest?.message ?? t("nodes.message.activated"));
          } catch (caught) {
            const selftest = caught instanceof ApiError ? (caught.payload as { selftest?: SelftestResult })?.selftest : undefined;
            toasts.warn(t("nodes.message.saved_not_active", { reason: selftest?.message ?? (caught instanceof Error ? caught.message : "") }));
          }
        } else {
          toasts.ok(t("nodes.message.saved_inactive"));
        }
      }

      open = false;
      onsaved();
    } catch (caught) {
      error = caught instanceof Error ? caught.message : t("nodes.error.save_failed");
    } finally {
      busy = false;
    }
  }
</script>

<Modal
  bind:open
  title={node ? t("nodes.edit.title", { name: node.name }) : t("nodes.action.add")}
  wide
  confirmLabel={t("common.action.save")}
  {busy}
  onconfirm={submit}
  oncancel={() => (open = false)}
>
  <Field label={t("common.field.name")}>
    <input type="text" bind:value={name} maxlength="64" placeholder={t("example.node_name")} />
  </Field>

  <Field
    label={t("nodes.field.api_url")}
    hint={t("nodes.field.api_url_hint")}
  >
    <input type="url" bind:value={apiUrl} placeholder={t("example.node_api_url")} />
  </Field>

  <Field label={t("nodes.field.api_key")} hint={node ? t("nodes.field.api_key_keep") : undefined}>
    <input type="password" bind:value={apiKey} autocomplete="off" />
  </Field>

  <Field
    label={t("nodes.field.transfer_address_long")}
    hint={t("nodes.field.transfer_address_hint")}
    error={transferWarning ?? undefined}
  >
    <input type="text" bind:value={transferAddress} placeholder="203.0.113.10" />
  </Field>

  <Field label={t("nodes.field.server_id_long")} hint={t("nodes.field.server_id_hint")}>
    <input type="text" bind:value={serverId} maxlength="64" />
  </Field>

  <Field label={t("common.field.description")} optional>
    <input type="text" bind:value={description} maxlength="200" />
  </Field>

  {#if !node}
    <label class="checkbox">
      <input type="checkbox" bind:checked={activate} data-testid="node-activate" />
      <span>{t("connection.field.active")}</span>
    </label>
  {/if}

  {#if usesTls}
    <p class="message ok">
      {t("nodes.field.internal_hostname_hint")}
    </p>
  {/if}

  {#if error}
    <p class="message error">{error}</p>
  {/if}
</Modal>
